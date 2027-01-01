package main

import (
	"archive/tar"
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/klauspost/compress/zstd"
)

// A "./" entry must not change the mode of the destination directory.
func TestExtractDotEntryDoesNotChmodDest(t *testing.T) {
	skipWithoutUnixModes(t)
	dest := t.TempDir()
	must(t, os.Chmod(dest, 0o700))
	buf := tarOf(t, &tar.Header{Name: "./", Typeflag: tar.TypeDir, Mode: 0o777})
	must(t, extractTar(buf, dest, false))
	fi, _ := os.Stat(dest)
	if fi.Mode().Perm() != 0o700 {
		t.Fatalf("dest mode changed to %v", fi.Mode().Perm())
	}
}

// Directories that already existed keep their permissions.
func TestExtractDoesNotChmodExistingDir(t *testing.T) {
	skipWithoutUnixModes(t)
	dest := t.TempDir()
	must(t, os.Mkdir(filepath.Join(dest, ".ssh"), 0o700))
	buf := tarOf(t, &tar.Header{Name: ".ssh/", Typeflag: tar.TypeDir, Mode: 0o777})
	must(t, extractTar(buf, dest, false))
	fi, _ := os.Stat(filepath.Join(dest, ".ssh"))
	if fi.Mode().Perm() != 0o700 {
		t.Fatalf("existing dir mode changed to %v", fi.Mode().Perm())
	}
}

// Modes from the archive are limited by the umask and lose setuid.
func TestExtractAppliesUmaskAndDropsSetuid(t *testing.T) {
	skipWithoutUnixModes(t)
	dest := t.TempDir()
	buf := tarOf(t,
		&tar.Header{Name: "d/", Typeflag: tar.TypeDir, Mode: 0o777},
		&tar.Header{Name: "d/f", Typeflag: tar.TypeReg, Mode: 0o4777},
	)
	must(t, extractTar(buf, dest, false))
	um := getUmask()
	for name, want := range map[string]fs.FileMode{"d": 0o777 &^ um, "d/f": 0o777 &^ um} {
		fi, err := os.Lstat(filepath.Join(dest, name))
		must(t, err)
		if fi.Mode().Perm() != want || fi.Mode()&fs.ModeSetuid != 0 {
			t.Errorf("%s: mode %v, want %v", name, fi.Mode(), want)
		}
	}
}

// Symlinks that are fine one at a time but escape through each other must
// not survive, and nothing may be written through them.
func TestExtractSymlinkChainEscape(t *testing.T) {
	root := t.TempDir()
	dest := filepath.Join(root, "dest")
	buf := tarOf(t,
		&tar.Header{Name: "data/", Typeflag: tar.TypeDir, Mode: 0o755},
		&tar.Header{Name: "data/s1", Typeflag: tar.TypeSymlink, Linkname: "."},
		&tar.Header{Name: "data/s2", Typeflag: tar.TypeSymlink, Linkname: "s1/.."},   // -> dest (inside)
		&tar.Header{Name: "data/s3", Typeflag: tar.TypeSymlink, Linkname: "s2/.."},   // -> root (outside!)
		&tar.Header{Name: "data/ok", Typeflag: tar.TypeSymlink, Linkname: "s1/../x"}, // inside
	)
	must(t, extractTar(buf, dest, false))
	if _, err := os.Lstat(filepath.Join(dest, "data", "s3")); err == nil {
		t.Fatal("escaping symlink chain s3 survived")
	}
	for _, n := range []string{"s1", "s2", "ok"} {
		if _, err := os.Lstat(filepath.Join(dest, "data", n)); err != nil {
			t.Errorf("legit symlink %s was removed: %v", n, err)
		}
	}

	// Writing through a symlink, even one from the same archive, is refused.
	buf = tarOf(t,
		&tar.Header{Name: "l", Typeflag: tar.TypeSymlink, Linkname: "sub"},
		&tar.Header{Name: "sub/", Typeflag: tar.TypeDir, Mode: 0o755},
		&tar.Header{Name: "l/x", Typeflag: tar.TypeSymlink, Linkname: "y"},
	)
	if err := extractTar(buf, t.TempDir(), false); err == nil {
		t.Fatal("expected refusal to create entry through a symlink")
	}
}

// A symlink loop must not hang extraction.
func TestExtractSymlinkLoop(t *testing.T) {
	buf := tarOf(t,
		&tar.Header{Name: "a", Typeflag: tar.TypeSymlink, Linkname: "b"},
		&tar.Header{Name: "b", Typeflag: tar.TypeSymlink, Linkname: "a/x/.."},
	)
	_ = extractTar(buf, t.TempDir(), false)
}

// The output must be skipped even when reached through a symlinked path.
func TestEncryptSkipsOutputViaSymlinkedPath(t *testing.T) {
	src := makeTree(t)
	alias := filepath.Join(t.TempDir(), "alias")
	must(t, os.Symlink(src, alias))
	id, _ := age.GenerateX25519Identity()
	out := filepath.Join(alias, "self.age") // inside src, via the alias
	must(t, Encrypt(src, out, []age.Recipient{id.Recipient()}, zstd.SpeedFastest, false))

	dest := t.TempDir()
	must(t, Decrypt(out, dest, []age.Identity{id}, false))
	matches, _ := filepath.Glob(filepath.Join(dest, "data", ".katenc-*"))
	if _, err := os.Lstat(filepath.Join(dest, "data", "self.age")); err == nil || len(matches) > 0 {
		t.Fatal("output archived into itself")
	}
}

// A passphrase file with an absurd scrypt work factor is rejected quickly
// instead of allocating huge amounts of memory.
func TestScryptWorkFactorCapped(t *testing.T) {
	t.Setenv(passphraseEnv, "correct horse battery staple")
	r, _ := age.NewScryptRecipient("correct horse battery staple")
	r.SetWorkFactor(10)
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, r)
	must(t, err)
	w.Write([]byte("x"))
	must(t, w.Close())
	// Rewrite the stanza's work factor to 30 (would need ~1 TiB of RAM).
	hostile := bytes.Replace(buf.Bytes(), []byte(" 10\n"), []byte(" 30\n"), 1)
	if bytes.Equal(hostile, buf.Bytes()) {
		t.Fatal("failed to patch header")
	}
	buf = *bytes.NewBuffer(hostile)

	ids, _ := buildIdentities(nil)
	_, err = age.Decrypt(&buf, ids...)
	if err == nil || !strings.Contains(err.Error(), "work factor") {
		t.Fatalf("want work factor rejection, got %v", err)
	}
}

// Truncating the ciphertext is detected.
func TestTruncatedFileFails(t *testing.T) {
	src := makeTree(t)
	id, _ := age.GenerateX25519Identity()
	out := filepath.Join(t.TempDir(), "x.age")
	must(t, Encrypt(src, out, []age.Recipient{id.Recipient()}, zstd.SpeedFastest, false))
	data, _ := os.ReadFile(out)
	must(t, os.WriteFile(out, data[:len(data)-10], 0o600))
	if err := Decrypt(out, t.TempDir(), []age.Identity{id}, false); err == nil {
		t.Fatal("expected failure on truncated file")
	}
}

// keygen -f must not follow a symlink at the output path.
func TestKeygenForceDoesNotFollowSymlink(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	must(t, os.WriteFile(victim, []byte("keep me"), 0o644))
	link := filepath.Join(dir, "key.txt")
	must(t, os.Symlink(victim, link))
	must(t, cmdKeygen([]string{"-o", link, "-f"}))
	if b, _ := os.ReadFile(victim); string(b) != "keep me" {
		t.Fatal("keygen wrote through symlink")
	}
	fi, _ := os.Lstat(link)
	if !fi.Mode().IsRegular() || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600) {
		t.Fatalf("key file mode %v", fi.Mode())
	}
}

func skipWithoutUnixModes(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no Unix permission bits")
	}
}
