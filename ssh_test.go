package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
	"golang.org/x/crypto/ssh"
)

// writeSSHKey writes a private key (optionally passphrase-protected) and its
// .pub file, returning the private key path.
func writeSSHKey(t *testing.T, dir, name string, priv crypto.PrivateKey, pass string) string {
	t.Helper()
	var block *pem.Block
	var err error
	if pass == "" {
		block, err = ssh.MarshalPrivateKey(priv, "test")
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(priv, "test", []byte(pass))
	}
	must(t, err)
	path := filepath.Join(dir, name)
	must(t, os.WriteFile(path, pem.EncodeToMemory(block), 0o600))
	signer, err := ssh.NewSignerFromKey(priv)
	must(t, err)
	must(t, os.WriteFile(path+".pub", ssh.MarshalAuthorizedKey(signer.PublicKey()), 0o644))
	return path
}

func TestSSHRoundTrip(t *testing.T) {
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	must(t, err)

	cases := []struct {
		name string
		key  crypto.PrivateKey
		pass string
	}{
		{"id_ed25519", edKey, ""},
		{"id_rsa", rsaKey, ""},
		{"id_ed25519_enc", edKey, "sshpass"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			keyPath := writeSSHKey(t, dir, c.name, c.key, c.pass)

			prompted := false
			old := sshKeyPassphrase
			sshKeyPassphrase = func(string) ([]byte, error) { prompted = true; return []byte(c.pass), nil }
			t.Cleanup(func() { sshKeyPassphrase = old })

			// Recipient via -R pointing at the .pub file.
			rs, err := buildRecipients(nil, []string{keyPath + ".pub"})
			must(t, err)
			src := makeTree(t)
			out := filepath.Join(dir, "x.age")
			must(t, Encrypt(src, out, rs, zstd.SpeedFastest, false))

			ids, err := buildIdentities([]string{keyPath})
			must(t, err)
			dest := t.TempDir()
			must(t, Decrypt(out, dest, ids, false))
			compareTrees(t, src, filepath.Join(dest, "data"))
			if prompted != (c.pass != "") {
				t.Errorf("prompted=%v, want %v", prompted, c.pass != "")
			}

			// A different SSH key must not decrypt it.
			_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
			otherIDs, err := buildIdentities([]string{writeSSHKey(t, t.TempDir(), "other", otherKey, "")})
			must(t, err)
			if err := Decrypt(out, t.TempDir(), otherIDs, false); err == nil {
				t.Fatal("expected failure with wrong SSH key")
			}
		})
	}
}

func TestSSHRecipientFlag(t *testing.T) {
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(edKey)
	line := string(ssh.MarshalAuthorizedKey(signer.PublicKey()))
	if _, err := buildRecipients([]string{line + " user@host"}, nil); err != nil {
		t.Fatalf("ssh -r: %v", err)
	}
	if _, err := buildRecipients([]string{"nope"}, nil); err == nil {
		t.Fatal("expected error for bad recipient")
	}
}

func TestRecipientsFileSkipsUnsupportedSSH(t *testing.T) {
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	edSigner, _ := ssh.NewSignerFromKey(edKey)
	ecSigner, _ := ssh.NewSignerFromKey(ecKey)
	ecLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(ecSigner.PublicKey())))

	dir := t.TempDir()
	mixed := filepath.Join(dir, "mixed.keys")
	must(t, os.WriteFile(mixed, []byte(
		ecLine+" me@yubikey\n"+string(ssh.MarshalAuthorizedKey(edSigner.PublicKey()))), 0o644))
	rs, err := buildRecipients(nil, []string{mixed})
	must(t, err)
	if len(rs) != 1 {
		t.Fatalf("got %d recipients, want 1", len(rs))
	}

	// A file with only unsupported keys is an error.
	onlyEC := filepath.Join(dir, "ec.keys")
	must(t, os.WriteFile(onlyEC, []byte(ecLine+"\n"), 0o644))
	if _, err := buildRecipients(nil, []string{onlyEC}); err == nil {
		t.Fatal("expected error when no usable recipients")
	}

	// Garbage lines are still a hard error.
	bad := filepath.Join(dir, "bad.keys")
	must(t, os.WriteFile(bad, []byte("not a key\n"), 0o644))
	if _, err := buildRecipients(nil, []string{bad}); err == nil {
		t.Fatal("expected error for malformed line")
	}

	// Inline -r with an unsupported key is an explicit error.
	if _, err := buildRecipients([]string{ecLine}, nil); err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Fatalf("want 'not supported' error, got %v", err)
	}
}
