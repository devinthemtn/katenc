package main

import (
	"archive/tar"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/klauspost/compress/zstd"
)

func shredAll(t *testing.T, root string) *shredResult {
	t.Helper()
	es, err := collectForShred(root)
	must(t, err)
	res, err := shredEntries(es, shredOptions{passes: 2})
	must(t, err)
	return res
}

func TestShredDirectory(t *testing.T) {
	root := makeTree(t)
	ro := filepath.Join(root, "readonly.txt")
	must(t, os.WriteFile(ro, []byte("ro"), 0o400))
	res := shredAll(t, root)
	if _, err := os.Lstat(root); err == nil {
		t.Fatalf("root still exists; kept: %v", res.kept)
	}
	if res.files != 4 || res.links != 1 {
		t.Fatalf("got %d files, %d links", res.files, res.links)
	}
}

func TestShredDoesNotFollowSymlinks(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "precious.txt")
	must(t, os.WriteFile(outside, []byte("keep me"), 0o644))
	dir := filepath.Join(t.TempDir(), "d")
	must(t, os.Mkdir(dir, 0o755))
	must(t, os.Symlink(outside, filepath.Join(dir, "link")))
	must(t, os.Symlink(filepath.Dir(outside), filepath.Join(dir, "dirlink")))
	shredAll(t, dir)
	if b, err := os.ReadFile(outside); err != nil || string(b) != "keep me" {
		t.Fatalf("symlink target damaged: %q %v", b, err)
	}
}

func TestShredHardLinkNotOverwritten(t *testing.T) {
	other := filepath.Join(t.TempDir(), "other")
	must(t, os.WriteFile(other, []byte("shared data"), 0o644))
	dir := filepath.Join(t.TempDir(), "d")
	must(t, os.Mkdir(dir, 0o755))
	must(t, os.Link(other, filepath.Join(dir, "hl")))
	res := shredAll(t, dir)
	if b, _ := os.ReadFile(other); string(b) != "shared data" {
		t.Fatal("hard-linked data was overwritten")
	}
	if _, err := os.Lstat(filepath.Join(dir, "hl")); err == nil {
		t.Fatal("hard link name not removed")
	}
	if len(res.kept) != 1 || !strings.Contains(res.kept[0], "hard links") {
		t.Fatalf("expected hard-link note, got %v", res.kept)
	}
}

func TestShredKeepsChangedFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "d")
	must(t, os.Mkdir(dir, 0o755))
	f := filepath.Join(dir, "f")
	must(t, os.WriteFile(f, []byte("v1"), 0o644))
	es, err := collectForShred(dir)
	must(t, err)
	must(t, os.WriteFile(f, []byte("version 2, longer"), 0o644)) // modified
	must(t, os.WriteFile(filepath.Join(dir, "new"), nil, 0o644)) // added later
	res, err := shredEntries(es, shredOptions{passes: 1})
	must(t, err)
	if b, _ := os.ReadFile(f); string(b) != "version 2, longer" {
		t.Fatal("modified file was shredded")
	}
	if _, err := os.Lstat(filepath.Join(dir, "new")); err != nil {
		t.Fatal("file added later was deleted")
	}
	if res.dirs != 0 {
		t.Fatal("non-empty dir removed")
	}
}

func TestRefuseDangerousTargets(t *testing.T) {
	home, _ := os.UserHomeDir()
	for _, p := range []string{"/", home} {
		if err := refuseDangerousTarget(p); err == nil {
			t.Errorf("%s: expected refusal", p)
		}
	}
	if err := refuseDangerousTarget(t.TempDir()); err != nil {
		t.Errorf("tempdir refused: %v", err)
	}
}

func TestEncryptThenShred(t *testing.T) {
	t.Setenv(passphraseEnv, "correct horse battery staple")
	src := makeTree(t)
	keep := makeTree(t) // reference copy for comparison
	out := filepath.Join(t.TempDir(), "x.age")
	must(t, cmdEncrypt([]string{"-shred", "-y", "-o", out, src}))
	if _, err := os.Lstat(src); err == nil {
		t.Fatal("source not deleted")
	}
	ids, _ := buildIdentities(nil)
	dest := t.TempDir()
	must(t, Decrypt(out, dest, ids, false))
	// makeTree writes random bytes to blob.bin, so compare the rest.
	must(t, os.Remove(filepath.Join(keep, "sub", "deep", "blob.bin")))
	must(t, os.Remove(filepath.Join(dest, "data", "sub", "deep", "blob.bin")))
	compareTrees(t, keep, filepath.Join(dest, "data"))
}

func TestVerifyArchiveCatchesMismatch(t *testing.T) {
	src := makeTree(t)
	pass := "correct horse battery staple"
	r, _ := age.NewScryptRecipient(pass)
	id, _ := age.NewScryptIdentity(pass)
	out := filepath.Join(t.TempDir(), "x.age")
	archived, err := encrypt(src, out, []age.Recipient{r}, zstd.SpeedFastest, false)
	must(t, err)
	must(t, verifyArchive(out, []age.Identity{id}, archived))
	if err := verifyArchive(out, []age.Identity{id}, archived[:len(archived)-1]); err == nil {
		t.Fatal("expected mismatch error")
	}
	data, _ := os.ReadFile(out)
	must(t, os.WriteFile(out, data[:len(data)-20], 0o600))
	if err := verifyArchive(out, []age.Identity{id}, archived); err == nil {
		t.Fatal("expected failure on truncated output")
	}
}

func TestShredWithoutTTYNeedsYes(t *testing.T) {
	if f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0); err == nil {
		f.Close()
		t.Skip("a terminal is available")
	}
	dir := filepath.Join(t.TempDir(), "d")
	must(t, os.Mkdir(dir, 0o755))
	if err := cmdShred([]string{dir}); err == nil {
		t.Fatal("expected refusal without -y and no terminal")
	}
	if _, err := os.Lstat(dir); err != nil {
		t.Fatal("deleted without confirmation")
	}
}

func TestVerifyArchiveComparesNamesLinksAndContents(t *testing.T) {
	id, _ := age.GenerateX25519Identity()
	out := filepath.Join(t.TempDir(), "x.age")
	archived, err := encrypt(makeTree(t), out, []age.Recipient{id.Recipient()}, zstd.SpeedFastest, false)
	must(t, err)
	ids := []age.Identity{id}
	must(t, verifyArchive(out, ids, archived))

	for what, change := range map[string]func(*entry) bool{
		"name": func(e *entry) bool { e.name += "x"; return true },
		"link": func(e *entry) bool { e.link += "x"; return e.typeflag == tar.TypeSymlink },
		// Same size, different contents.
		"content": func(e *entry) bool { e.sum[0] ^= 1; return e.typeflag == tar.TypeReg },
	} {
		tried := false
		for i := range archived {
			mod := append([]entry(nil), archived...)
			if !change(&mod[i]) {
				continue
			}
			tried = true
			if err := verifyArchive(out, ids, mod); err == nil {
				t.Errorf("changed %s of %s not detected", what, archived[i].name)
			}
		}
		if !tried {
			t.Errorf("%s: nothing to change", what)
		}
	}
}

func TestRefuseParentsOfHome(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "users", "me")
	inside := filepath.Join(home, "docs")
	sibling := filepath.Join(root, "users", "me2")
	must(t, os.MkdirAll(inside, 0o755))
	must(t, os.Mkdir(sibling, 0o755))
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for _, p := range []string{home, filepath.Dir(home), root} {
		if err := refuseDangerousTarget(p); err == nil {
			t.Errorf("%s: expected refusal", p)
		}
	}
	for _, p := range []string{inside, sibling} {
		if err := refuseDangerousTarget(p); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
}
