package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
)

func TestPostQuantumRoundTrip(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "pq.txt")
	must(t, cmdKeygen([]string{"-pq", "-o", keyPath}))

	data, err := os.ReadFile(keyPath)
	must(t, err)
	var pub string
	for _, line := range strings.Split(string(data), "\n") {
		if p, ok := strings.CutPrefix(line, "# public key: "); ok {
			pub = p
		}
	}
	if !strings.HasPrefix(pub, "age1pq1") {
		t.Fatalf("not a post-quantum public key: %q", pub)
	}

	rs, err := buildRecipients([]string{pub}, nil)
	must(t, err)
	src := makeTree(t)
	out := filepath.Join(dir, "x.age")
	must(t, Encrypt(src, out, rs, zstd.SpeedFastest, false))

	ids, err := buildIdentities([]string{keyPath})
	must(t, err)
	dest := t.TempDir()
	must(t, Decrypt(out, dest, ids, false))
	compareTrees(t, src, filepath.Join(dest, "data"))
}

func TestPostQuantumMixRejected(t *testing.T) {
	dir := t.TempDir()
	pqKey, classicKey := filepath.Join(dir, "pq.txt"), filepath.Join(dir, "c.txt")
	must(t, cmdKeygen([]string{"-pq", "-o", pqKey}))
	must(t, cmdKeygen([]string{"-o", classicKey}))
	pubOf := func(p string) string {
		b, _ := os.ReadFile(p)
		for _, l := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(l, "# public key: "); ok {
				return v
			}
		}
		return ""
	}
	_, err := buildRecipients([]string{pubOf(pqKey), pubOf(classicKey)}, nil)
	if err == nil || !strings.Contains(err.Error(), "can't be mixed") {
		t.Fatalf("want mix error, got %v", err)
	}
}
