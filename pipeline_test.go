package main

import (
	"archive/tar"
	"bytes"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/klauspost/compress/zstd"
)

func makeTree(t *testing.T) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "data")
	must(t, os.MkdirAll(filepath.Join(root, "sub", "deep"), 0o755))
	must(t, os.MkdirAll(filepath.Join(root, "empty"), 0o755))
	must(t, os.WriteFile(filepath.Join(root, "hello.txt"), []byte(strings.Repeat("hello world\n", 1000)), 0o644))
	bin := make([]byte, 100_000)
	rand.Read(bin)
	must(t, os.WriteFile(filepath.Join(root, "sub", "deep", "blob.bin"), bin, 0o600))
	must(t, os.WriteFile(filepath.Join(root, "sub", "run.sh"), []byte("#!/bin/sh\necho hi\n"), 0o755))
	must(t, os.Symlink("../hello.txt", filepath.Join(root, "sub", "link")))
	return root
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func compareTrees(t *testing.T, a, b string) {
	t.Helper()
	must(t, filepath.Walk(a, func(p string, ai os.FileInfo, err error) error {
		must(t, err)
		rel, _ := filepath.Rel(a, p)
		bi, err := os.Lstat(filepath.Join(b, rel))
		if err != nil {
			t.Errorf("missing %s: %v", rel, err)
			return nil
		}
		if ai.Mode() != bi.Mode() {
			t.Errorf("%s: mode %v != %v", rel, ai.Mode(), bi.Mode())
		}
		switch {
		case ai.Mode().IsRegular():
			x, _ := os.ReadFile(p)
			y, _ := os.ReadFile(filepath.Join(b, rel))
			if !bytes.Equal(x, y) {
				t.Errorf("%s: content differs", rel)
			}
		case ai.Mode()&os.ModeSymlink != 0:
			x, _ := os.Readlink(p)
			y, _ := os.Readlink(filepath.Join(b, rel))
			if x != y {
				t.Errorf("%s: link %q != %q", rel, x, y)
			}
		}
		return nil
	}))
}

func TestRoundTripKeyDir(t *testing.T) {
	src := makeTree(t)
	id, _ := age.GenerateX25519Identity()
	out := filepath.Join(t.TempDir(), "x.tar.zst.age")
	must(t, Encrypt(src, out, []age.Recipient{id.Recipient()}, zstd.SpeedBetterCompression, false))

	dest := t.TempDir()
	must(t, Decrypt(out, dest, []age.Identity{id}, false))
	compareTrees(t, src, filepath.Join(dest, "data"))

	// Wrong key fails.
	other, _ := age.GenerateX25519Identity()
	if err := Decrypt(out, t.TempDir(), []age.Identity{other}, false); err == nil {
		t.Fatal("expected failure with wrong key")
	}
}

func TestRoundTripPassphraseFile(t *testing.T) {
	t.Setenv(passphraseEnv, "correct horse battery staple")
	dir := t.TempDir()
	src := filepath.Join(dir, "note.txt")
	must(t, os.WriteFile(src, []byte("secret"), 0o640))

	rs, err := buildRecipients(nil, nil)
	must(t, err)
	out := filepath.Join(dir, "note.age")
	must(t, Encrypt(src, out, rs, zstd.SpeedFastest, false))

	ids, _ := buildIdentities(nil)
	dest := t.TempDir()
	must(t, Decrypt(out, dest, ids, false))
	got, err := os.ReadFile(filepath.Join(dest, "note.txt"))
	must(t, err)
	if string(got) != "secret" {
		t.Fatalf("got %q", got)
	}

	t.Setenv(passphraseEnv, "wrong")
	if err := Decrypt(out, t.TempDir(), ids, false); err == nil {
		t.Fatal("expected failure with wrong passphrase")
	}
}

func TestEncryptOutputInsideSource(t *testing.T) {
	src := makeTree(t)
	id, _ := age.GenerateX25519Identity()
	out := filepath.Join(src, "self.age")
	must(t, Encrypt(src, out, []age.Recipient{id.Recipient()}, zstd.SpeedFastest, false))
	dest := t.TempDir()
	must(t, Decrypt(out, dest, []age.Identity{id}, false))
	if _, err := os.Lstat(filepath.Join(dest, "data", "self.age")); err == nil {
		t.Fatal("output file archived into itself")
	}
}

func TestNoOverwrite(t *testing.T) {
	src := makeTree(t)
	id, _ := age.GenerateX25519Identity()
	out := filepath.Join(t.TempDir(), "x.age")
	rs := []age.Recipient{id.Recipient()}
	must(t, Encrypt(src, out, rs, zstd.SpeedFastest, false))
	if err := Encrypt(src, out, rs, zstd.SpeedFastest, false); err == nil {
		t.Fatal("expected refusal to overwrite output")
	}
	must(t, Encrypt(src, out, rs, zstd.SpeedFastest, true))

	dest := t.TempDir()
	must(t, Decrypt(out, dest, []age.Identity{id}, false))
	if err := Decrypt(out, dest, []age.Identity{id}, false); err == nil {
		t.Fatal("expected refusal to overwrite extracted files")
	}
	must(t, Decrypt(out, dest, []age.Identity{id}, true))
}

func tarOf(t *testing.T, entries ...*tar.Header) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, h := range entries {
		if h.Typeflag == tar.TypeReg {
			h.Size = 1
		}
		must(t, tw.WriteHeader(h))
		if h.Typeflag == tar.TypeReg {
			tw.Write([]byte("x"))
		}
	}
	must(t, tw.Close())
	return &buf
}

func TestExtractRejectsTraversal(t *testing.T) {
	for _, name := range []string{"../evil", "/abs/evil", "a/../../evil"} {
		buf := tarOf(t, &tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644})
		if err := extractTar(buf, t.TempDir(), false); err == nil {
			t.Errorf("%s: expected rejection", name)
		}
	}
}

func TestExtractSymlinkEscape(t *testing.T) {
	outside := t.TempDir()
	buf := tarOf(t,
		&tar.Header{Name: "a/link", Typeflag: tar.TypeSymlink, Linkname: outside},
		&tar.Header{Name: "a/rel", Typeflag: tar.TypeSymlink, Linkname: "../../x"},
		&tar.Header{Name: "a/link/pwned", Typeflag: tar.TypeReg, Mode: 0o644},
	)
	dest := t.TempDir()
	_ = extractTar(buf, dest, false)
	if _, err := os.Lstat(filepath.Join(outside, "pwned")); err == nil {
		t.Fatal("wrote outside destination")
	}
	for _, n := range []string{"a/rel"} {
		if _, err := os.Lstat(filepath.Join(dest, n)); err == nil {
			t.Errorf("escaping symlink %s was created", n)
		}
	}
}
