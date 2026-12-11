package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"filippo.io/age"
	"filippo.io/age/agessh"
	"golang.org/x/crypto/ssh"
	"golang.org/x/term"
)

// passphraseEnv lets scripts supply a passphrase without a TTY prompt.
const passphraseEnv = "KATENC_PASSPHRASE"

// parseRecipient accepts an age X25519 key (age1...) or an SSH public key
// (ssh-ed25519 / ssh-rsa, as found in .pub or authorized_keys files).
func parseRecipient(s string) (age.Recipient, error) {
	s = strings.TrimSpace(s)
	switch {
	case strings.HasPrefix(s, "age1"):
		return age.ParseX25519Recipient(s)
	case strings.HasPrefix(s, "ssh-"):
		return agessh.ParseRecipient(s)
	default:
		if pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(s)); err == nil {
			return nil, fmt.Errorf("SSH key type %s is not supported by age (use ssh-ed25519 or ssh-rsa)", pk.Type())
		}
		return nil, errors.New("unknown recipient type (want age1... or ssh-ed25519/ssh-rsa)")
	}
}

// buildRecipients parses -r values and -R files. If none were given it
// falls back to a passphrase (scrypt) recipient.
func buildRecipients(keys, files []string) ([]age.Recipient, error) {
	var out []age.Recipient
	for _, k := range keys {
		r, err := parseRecipient(k)
		if err != nil {
			return nil, fmt.Errorf("invalid recipient %q: %w", k, err)
		}
		out = append(out, r)
	}
	for _, f := range files {
		rs, err := parseRecipientsFile(f)
		if err != nil {
			return nil, err
		}
		out = append(out, rs...)
	}
	if len(out) > 0 {
		return out, nil
	}

	pass, err := getPassphrase(true)
	if err != nil {
		return nil, err
	}
	r, err := age.NewScryptRecipient(pass)
	if err != nil {
		return nil, err
	}
	return []age.Recipient{r}, nil
}

// buildIdentities parses -i files. If none were given, it returns an identity
// that prompts for a passphrase only if the file is passphrase-encrypted.
func buildIdentities(files []string) ([]age.Identity, error) {
	if len(files) == 0 {
		return []age.Identity{&lazyScryptIdentity{}}, nil
	}
	var out []age.Identity
	for _, f := range files {
		ids, err := parseIdentityFile(f)
		if err != nil {
			return nil, err
		}
		out = append(out, ids...)
	}
	return out, nil
}

// parseRecipientsFile reads one recipient per line (age or SSH keys);
// blank lines and # comments are ignored. An ssh .pub file works as-is.
func parseRecipientsFile(name string) ([]age.Recipient, error) {
	data, err := os.ReadFile(name)
	if err != nil {
		return nil, err
	}
	var out []age.Recipient
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Valid SSH keys of a type age can't use (ECDSA, sk-*, DSA...) are
		// common in authorized_keys / GitHub .keys lists: skip, don't fail.
		if pk, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(line)); err == nil && !supportedSSHKeyType(pk.Type()) {
			if comment != "" {
				comment = " (" + comment + ")"
			}
			fmt.Fprintf(os.Stderr, "katenc: warning: %s:%d: skipping unsupported %s key%s\n", name, i+1, pk.Type(), comment)
			continue
		}
		r, err := parseRecipient(line)
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", name, i+1, err)
		}
		out = append(out, r)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: no usable recipients found", name)
	}
	return out, nil
}

func supportedSSHKeyType(t string) bool {
	return t == ssh.KeyAlgoED25519 || t == ssh.KeyAlgoRSA
}

// parseIdentityFile loads an age key file or an SSH private key
// (ed25519 or RSA, optionally passphrase-protected).
func parseIdentityFile(name string) ([]age.Identity, error) {
	data, err := os.ReadFile(name)
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(data)
	if bytes.HasPrefix(trimmed, []byte("-----BEGIN")) && !bytes.HasPrefix(trimmed, []byte("-----BEGIN AGE")) {
		return parseSSHIdentity(name, data)
	}
	ids, err := age.ParseIdentities(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("identity file %s: %w", name, err)
	}
	return ids, nil
}

// sshKeyPassphrase prompts for an SSH key's passphrase; tests override it.
var sshKeyPassphrase = func(name string) ([]byte, error) {
	p, err := readPassword(fmt.Sprintf("Passphrase for SSH key %s: ", name))
	return []byte(p), err
}

func parseSSHIdentity(name string, pemBytes []byte) ([]age.Identity, error) {
	id, err := agessh.ParseIdentity(pemBytes)
	var missing *ssh.PassphraseMissingError
	if errors.As(err, &missing) {
		pub := missing.PublicKey
		if pub == nil {
			// Older PEM formats don't embed the public key; use the .pub file.
			pubData, err := os.ReadFile(name + ".pub")
			if err != nil {
				return nil, fmt.Errorf("encrypted SSH key %s needs %s.pub alongside it (or convert with `ssh-keygen -p -m RFC4716`): %w", name, name, err)
			}
			if pub, _, _, _, err = ssh.ParseAuthorizedKey(pubData); err != nil {
				return nil, fmt.Errorf("%s.pub: %w", name, err)
			}
		}
		// The prompt only fires if the file actually has a stanza for this key.
		eid, err := agessh.NewEncryptedSSHIdentity(pub, pemBytes, func() ([]byte, error) {
			return sshKeyPassphrase(name)
		})
		if err != nil {
			return nil, fmt.Errorf("SSH key %s: %w", name, err)
		}
		return []age.Identity{eid}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("SSH key %s: %w", name, err)
	}
	return []age.Identity{id}, nil
}

// lazyScryptIdentity defers the passphrase prompt until age confirms the file
// was encrypted with a passphrase.
type lazyScryptIdentity struct{}

func (*lazyScryptIdentity) Unwrap(stanzas []*age.Stanza) ([]byte, error) {
	if len(stanzas) != 1 || stanzas[0].Type != "scrypt" {
		return nil, errors.New("file is encrypted to public keys; pass the key file (age or SSH private key) with -i")
	}
	pass, err := getPassphrase(false)
	if err != nil {
		return nil, err
	}
	id, err := age.NewScryptIdentity(pass)
	if err != nil {
		return nil, err
	}
	id.SetMaxWorkFactor(30)
	key, err := id.Unwrap(stanzas)
	if errors.Is(err, age.ErrIncorrectIdentity) {
		return nil, errors.New("incorrect passphrase")
	}
	return key, err
}

func getPassphrase(confirm bool) (string, error) {
	if p, ok := os.LookupEnv(passphraseEnv); ok {
		if p == "" {
			return "", fmt.Errorf("%s is set but empty", passphraseEnv)
		}
		return p, nil
	}
	p, err := readPassword("Passphrase: ")
	if err != nil {
		return "", err
	}
	if p == "" {
		return "", errors.New("empty passphrase")
	}
	if confirm {
		p2, err := readPassword("Confirm passphrase: ")
		if err != nil {
			return "", err
		}
		if p != p2 {
			return "", errors.New("passphrases do not match")
		}
	}
	return p, nil
}

func readPassword(prompt string) (string, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		if term.IsTerminal(int(os.Stdin.Fd())) {
			fmt.Fprint(os.Stderr, prompt)
			b, err := term.ReadPassword(int(os.Stdin.Fd()))
			fmt.Fprintln(os.Stderr)
			return string(b), err
		}
		return "", fmt.Errorf("no terminal available for passphrase prompt; set %s", passphraseEnv)
	}
	defer tty.Close()
	fmt.Fprint(tty, prompt)
	b, err := term.ReadPassword(int(tty.Fd()))
	fmt.Fprintln(tty)
	return string(b), err
}

// keygen writes a new X25519 identity to w and returns its public key.
func keygen(w io.Writer) (string, error) {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		return "", err
	}
	pub := id.Recipient().String()
	_, err = fmt.Fprintf(w, "# created: %s\n# public key: %s\n%s\n",
		time.Now().Format(time.RFC3339), pub, id.String())
	return pub, err
}
