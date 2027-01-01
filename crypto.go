package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"filippo.io/age"
	"filippo.io/age/agessh"
	"golang.org/x/crypto/ssh"
	"golang.org/x/term"
)

// passphraseEnv lets scripts supply a passphrase without a TTY prompt.
const passphraseEnv = "KATENC_PASSPHRASE"

// parseRecipient accepts an age key (age1... or post-quantum age1pq1...) or
// an SSH public key (ssh-ed25519 / ssh-rsa, as in .pub or authorized_keys).
func parseRecipient(s string) (age.Recipient, error) {
	s = strings.TrimSpace(s)
	switch {
	case strings.HasPrefix(s, "age1pq1"):
		return age.ParseHybridRecipient(s)
	case strings.HasPrefix(s, "age1"):
		return age.ParseX25519Recipient(s)
	case strings.HasPrefix(s, "ssh-"):
		return agessh.ParseRecipient(s)
	default:
		if pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(s)); err == nil {
			return nil, fmt.Errorf("SSH key type %s is not supported by age (use ssh-ed25519 or ssh-rsa)", pk.Type())
		}
		return nil, errors.New("unknown recipient type (want age1..., age1pq1... or ssh-ed25519/ssh-rsa)")
	}
}

// buildRecipients parses -r values and -R files. If none were given it
// falls back to a passphrase (scrypt) recipient.
func buildRecipients(keys, files []string) ([]age.Recipient, error) {
	rs, _, err := buildRecipientsVerify(keys, files)
	return rs, err
}

// buildRecipientsVerify is buildRecipients, also returning identities that
// can decrypt the result when katenc knows them (the passphrase case), so
// the output can be verified before anything is deleted.
func buildRecipientsVerify(keys, files []string) ([]age.Recipient, []age.Identity, error) {
	var out []age.Recipient
	for _, k := range keys {
		r, err := parseRecipient(k)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid recipient %q: %w", k, err)
		}
		out = append(out, r)
	}
	for _, f := range files {
		rs, err := parseRecipientsFile(f)
		if err != nil {
			return nil, nil, err
		}
		out = append(out, rs...)
	}
	if len(out) > 0 {
		return out, nil, checkRecipientMix(out)
	}

	pass, err := getPassphrase(true)
	if err != nil {
		return nil, nil, err
	}
	r, err := age.NewScryptRecipient(pass)
	if err != nil {
		return nil, nil, err
	}
	id, err := age.NewScryptIdentity(pass)
	if err != nil {
		return nil, nil, err
	}
	return []age.Recipient{r}, []age.Identity{id}, nil
}

// checkRecipientMix rejects mixing post-quantum and classic recipients:
// age refuses it, since a classic recipient would undo the post-quantum
// protection. Say so plainly instead of age's generic label error.
func checkRecipientMix(rs []age.Recipient) error {
	pq := 0
	for _, r := range rs {
		if _, ok := r.(*age.HybridRecipient); ok {
			pq++
		}
	}
	if pq > 0 && pq < len(rs) {
		return errors.New("post-quantum keys (age1pq1...) can't be mixed with classic age or SSH keys in one file; " +
			"use only post-quantum keys, or only classic ones")
	}
	return nil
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
			warnf("%s:%d: skipping unsupported %s key%s", name, i+1, pk.Type(), comment)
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
	// Keep age's default max work factor (2^22): a crafted file can't make
	// us burn unbounded CPU and memory on scrypt.
	id, err := age.NewScryptIdentity(pass)
	if err != nil {
		return nil, err
	}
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
		if len([]rune(p)) < minPassphraseLen {
			warnf("passphrase is shorter than %d characters; anyone who gets the file can try to guess it offline", minPassphraseLen)
		}
	}
	return p, nil
}

const minPassphraseLen = 12

// termState lets the interrupt handler turn echo back on if Ctrl-C arrives
// mid-prompt.
var termState struct {
	sync.Mutex
	fd    int
	state *term.State
}

func restoreTerminal() {
	termState.Lock()
	defer termState.Unlock()
	if termState.state != nil {
		term.Restore(termState.fd, termState.state)
		termState.state = nil
	}
}

// openTerminal returns files for prompting the user: /dev/tty if there is
// one, otherwise (e.g. on Windows) stdin and stderr if stdin is a terminal.
// Call done when finished.
func openTerminal() (in, out *os.File, done func(), err error) {
	if tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0); err == nil {
		return tty, tty, func() { tty.Close() }, nil
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return nil, nil, nil, errors.New("no terminal available")
	}
	return os.Stdin, os.Stderr, func() {}, nil
}

func readPassword(prompt string) (string, error) {
	in, out, done, err := openTerminal()
	if err != nil {
		return "", fmt.Errorf("%w for passphrase prompt; set %s", err, passphraseEnv)
	}
	defer done()
	fd := int(in.Fd())
	if st, err := term.GetState(fd); err == nil {
		termState.Lock()
		termState.fd, termState.state = fd, st
		termState.Unlock()
		defer restoreTerminal()
	}
	fmt.Fprint(out, prompt)
	b, err := term.ReadPassword(fd)
	fmt.Fprintln(out)
	return string(b), err
}

// keygen writes a new identity to w and returns its public key: X25519 by
// default, or a post-quantum hybrid (ML-KEM-768 + X25519) key with pq.
func keygen(w io.Writer, pq bool) (string, error) {
	var pub, priv string
	if pq {
		id, err := age.GenerateHybridIdentity()
		if err != nil {
			return "", err
		}
		pub, priv = id.Recipient().String(), id.String()
	} else {
		id, err := age.GenerateX25519Identity()
		if err != nil {
			return "", err
		}
		pub, priv = id.Recipient().String(), id.String()
	}
	_, err := fmt.Fprintf(w, "# created: %s\n# public key: %s\n%s\n",
		time.Now().Format(time.RFC3339), pub, priv)
	return pub, err
}
