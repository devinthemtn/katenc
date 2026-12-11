package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"filippo.io/age"
	"github.com/klauspost/compress/zstd"
)

// Encrypt streams src through tar -> zstd -> age into out. The output is
// written to a temp file and renamed into place only on success.
func Encrypt(src, out string, recipients []age.Recipient, level zstd.EncoderLevel, force bool) (err error) {
	src, err = filepath.Abs(src)
	if err != nil {
		return err
	}
	// Archive the target of a symlinked root, not the link itself.
	if src, err = filepath.EvalSymlinks(src); err != nil {
		return err
	}
	out, err = filepath.Abs(out)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(out); err == nil && !force {
		return fmt.Errorf("%s already exists (use -f to overwrite)", out)
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}

	tmp, err := os.CreateTemp(filepath.Dir(out), ".katenc-*.tmp")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()

	bw := bufio.NewWriterSize(tmp, 1<<20)
	aw, err := age.Encrypt(bw, recipients...)
	if err != nil {
		return err
	}
	zw, err := zstd.NewWriter(aw, zstd.WithEncoderLevel(level))
	if err != nil {
		return err
	}

	skip := map[string]bool{tmp.Name(): true, out: true}
	if err = writeTar(zw, src, skip); err != nil {
		zw.Close()
		return err
	}
	if err = zw.Close(); err != nil {
		return err
	}
	if err = aw.Close(); err != nil {
		return err
	}
	if err = bw.Flush(); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), out)
}

// Decrypt streams in through age -> zstd -> tar, extracting into dest.
func Decrypt(in, dest string, identities []age.Identity, force bool) error {
	f, err := os.Open(in)
	if err != nil {
		return err
	}
	defer f.Close()

	ar, err := age.Decrypt(bufio.NewReaderSize(f, 1<<20), identities...)
	if err != nil {
		return fmt.Errorf("decrypt: %w", err)
	}
	zr, err := zstd.NewReader(ar)
	if err != nil {
		return err
	}
	defer zr.Close()

	if err := extractTar(zr, dest, force); err != nil {
		return err
	}
	// Drain the rest so age verifies the final chunk and truncation or
	// tampering after the tar end marker is still caught.
	if _, err := io.Copy(io.Discard, zr); err != nil {
		return fmt.Errorf("integrity check failed: %w", err)
	}
	return nil
}
