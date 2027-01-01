package main

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/klauspost/compress/zstd"
)

func writeKey(t *testing.T) (path, pub string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "key.txt")
	var buf bytes.Buffer
	pub, err := keygen(&buf, false)
	must(t, err)
	must(t, os.WriteFile(path, buf.Bytes(), 0o600))
	return path, pub
}

// checkInspect runs list and verify on a good archive of makeTree.
func checkInspect(t *testing.T, out string, ids []age.Identity) {
	t.Helper()
	var buf bytes.Buffer
	must(t, listArchive(&buf, out, ids))
	for _, want := range []string{"data/hello.txt\n", "data/empty/\n", "data/sub/link -> ../hello.txt\n"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("listing lacks %q:\n%s", want, buf.String())
		}
	}
	files, size, err := checkArchive(out, ids)
	must(t, err)
	if want := int64(12000 + 100_000 + 18); files != 3 || size != want {
		t.Errorf("got %d files, %d bytes; want 3, %d", files, size, want)
	}
}

func TestListAndVerifyAgeKey(t *testing.T) {
	key, pub := writeKey(t)
	dir := t.TempDir()
	out := filepath.Join(dir, "x.age")
	must(t, cmdEncrypt([]string{makeTree(t), "-r", pub, "-o", out}))
	ids, err := buildIdentities([]string{key})
	must(t, err)
	checkInspect(t, out, ids)
	must(t, cmdVerify([]string{out, "-i", key}))

	otherKey, _ := writeKey(t)
	other, err := buildIdentities([]string{otherKey})
	must(t, err)
	if err := listArchive(&bytes.Buffer{}, out, other); err == nil {
		t.Error("list: expected failure with wrong key")
	}
	if _, _, err := checkArchive(out, other); err == nil {
		t.Error("verify: expected failure with wrong key")
	}

	data, err := os.ReadFile(out)
	must(t, err)
	must(t, os.WriteFile(out, data[:len(data)-20], 0o600))
	if err := listArchive(&bytes.Buffer{}, out, ids); err == nil || !strings.Contains(err.Error(), "incomplete") {
		t.Errorf("list: truncated file gave %v", err)
	}
	if _, _, err := checkArchive(out, ids); err == nil {
		t.Error("verify: expected failure on truncated file")
	}

	des, err := os.ReadDir(dir)
	must(t, err)
	if len(des) != 1 {
		t.Errorf("unexpected files written: %v", des)
	}
}

func TestListAndVerifySSHKey(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	key := writeSSHKey(t, t.TempDir(), "id", priv, "")
	out := filepath.Join(t.TempDir(), "x.age")
	must(t, cmdEncrypt([]string{makeTree(t), "-R", key + ".pub", "-o", out}))
	ids, err := buildIdentities([]string{key})
	must(t, err)
	checkInspect(t, out, ids)
}

func TestListAndVerifyPassphrase(t *testing.T) {
	t.Setenv(passphraseEnv, "correct horse battery staple")
	out := filepath.Join(t.TempDir(), "x.age")
	must(t, cmdEncrypt([]string{makeTree(t), "-o", out}))
	ids, err := buildIdentities(nil)
	must(t, err)
	checkInspect(t, out, ids)
}

func TestListEscapesNames(t *testing.T) {
	id, _ := age.GenerateX25519Identity()
	buf := tarOf(t,
		&tar.Header{Name: "a\x1b[2J\n\"q\"", Typeflag: tar.TypeReg},
		&tar.Header{Name: "l", Typeflag: tar.TypeSymlink, Linkname: "\x1b]0;x\a"},
	)
	out := filepath.Join(t.TempDir(), "x.age")
	f, err := os.Create(out)
	must(t, err)
	aw, err := age.Encrypt(f, id.Recipient())
	must(t, err)
	zw, err := zstd.NewWriter(aw)
	must(t, err)
	_, err = zw.Write(buf.Bytes())
	must(t, err)
	must(t, zw.Close())
	must(t, aw.Close())
	must(t, f.Close())

	var got bytes.Buffer
	must(t, listArchive(&got, out, []age.Identity{id}))
	if strings.ContainsAny(got.String(), "\x1b\a") || strings.Count(got.String(), "\n") != 2 {
		t.Errorf("unescaped output: %q", got.String())
	}
	if !strings.Contains(got.String(), `a\x1b[2J\n"q"`) {
		t.Errorf("unexpected escaping: %q", got.String())
	}
}

func TestEncryptShredWithIdentity(t *testing.T) {
	key, pub := writeKey(t)
	wrong, _ := writeKey(t)
	src := makeTree(t)
	out := filepath.Join(t.TempDir(), "x.age")

	// Rejected before anything is written.
	t.Setenv(passphraseEnv, "correct horse battery staple")
	for _, args := range [][]string{
		{src, "-o", out, "-r", pub, "-i", key},                 // no -shred
		{src, "-o", out, "-i", key, "-shred", "-y"},            // passphrase mode
		{src, "-o", out, "-r", pub, "-i", src, "-shred", "-y"}, // unreadable key
	} {
		if err := cmdEncrypt(args); err == nil {
			t.Errorf("%v: expected an error", args)
		}
		if _, err := os.Lstat(out); err == nil {
			t.Fatalf("%v: output was written", args)
		}
	}

	if err := cmdEncrypt([]string{src, "-o", out, "-r", pub, "-i", wrong, "-shred", "-y"}); err == nil {
		t.Error("expected failure with the wrong key")
	}
	if _, err := os.Lstat(filepath.Join(src, "hello.txt")); err != nil {
		t.Fatal("source deleted although verification failed")
	}
	if _, err := os.Lstat(out); err != nil {
		t.Error("output removed although only verification failed")
	}

	must(t, cmdEncrypt([]string{src, "-o", out, "-f", "-r", pub, "-i", key, "-shred", "-y"}))
	if _, err := os.Lstat(src); err == nil {
		t.Error("source not deleted")
	}
	must(t, cmdVerify([]string{"-i", key, out}))
}

func TestEscapeControl(t *testing.T) {
	for in, want := range map[string]string{
		"C:\\dir\\é \"q\"": "C:\\dir\\é \"q\"",
		"a\x1b[2J\nb\a":    `a\x1b[2J\nb\a`,
		"bad\xff\u202e":    `bad\xff\u202e`,
	} {
		if got := escapeControl(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

// Warnings about a malicious archive must not reach the terminal raw.
func TestExtractWarningsEscapeNames(t *testing.T) {
	r, w, err := os.Pipe()
	must(t, err)
	old := os.Stderr
	os.Stderr = w
	err = extractTar(tarOf(t,
		&tar.Header{Name: "l\x1b[2J", Typeflag: tar.TypeSymlink, Linkname: "../../\x1b]0;x\a"},
		&tar.Header{Name: "p\x1b[2J", Typeflag: tar.TypeFifo},
	), t.TempDir(), false)
	os.Stderr = old
	w.Close()
	must(t, err)
	got, err := io.ReadAll(r)
	must(t, err)
	if bytes.ContainsAny(got, "\x1b\a") || bytes.Count(got, []byte("\n")) != 2 {
		t.Errorf("bad warnings: %q", got)
	}
}
