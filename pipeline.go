package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"

	"filippo.io/age"
	"github.com/klauspost/compress/zstd"
)

// maxDecoderWindow bounds zstd decoder memory for untrusted input. katenc's
// encoder uses at most 8 MiB; 128 MiB also covers `zstd --long=27`.
const maxDecoderWindow = 128 << 20

// Encrypt streams src through tar -> zstd -> age into out. The output is
// written to a temp file and moved into place only on success.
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
	outInfo, statErr := os.Lstat(out)
	switch {
	case statErr == nil && !force:
		return fmt.Errorf("%s already exists (use -f to overwrite)", out)
	case statErr != nil && !errors.Is(statErr, fs.ErrNotExist):
		return statErr
	}

	tmp, err := os.CreateTemp(filepath.Dir(out), ".katenc-*.tmp")
	if err != nil {
		return err
	}
	removeOnInterrupt(tmp.Name())
	defer func() {
		removeOnInterrupt("")
		if err != nil {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()

	// Never archive the output into itself (compared by inode, so symlinked
	// paths can't defeat it).
	skip := []os.FileInfo{}
	if fi, err := tmp.Stat(); err == nil {
		skip = append(skip, fi)
	}
	if outInfo != nil {
		skip = append(skip, outInfo)
	}

	bw := bufio.NewWriterSize(tmp, 1<<20)
	aw, err := age.Encrypt(bw, recipients...)
	if err != nil {
		return err
	}
	zw, err := zstd.NewWriter(aw, zstd.WithEncoderLevel(level))
	if err != nil {
		return err
	}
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
	if force {
		return os.Rename(tmp.Name(), out)
	}
	return renameNoReplace(tmp.Name(), out)
}

// renameNoReplace moves tmp to out, failing if out appeared in the meantime.
// It hard-links where the filesystem supports it, which is atomic.
func renameNoReplace(tmp, out string) error {
	err := os.Link(tmp, out)
	switch {
	case err == nil:
		return os.Remove(tmp)
	case errors.Is(err, fs.ErrExist):
		return fmt.Errorf("%s already exists (use -f to overwrite)", out)
	}
	// No hard links here (e.g. FAT, some network mounts): best effort.
	if _, err := os.Lstat(out); err == nil {
		return fmt.Errorf("%s already exists (use -f to overwrite)", out)
	}
	return os.Rename(tmp, out)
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
	zr, err := zstd.NewReader(ar, zstd.WithDecoderMaxWindow(maxDecoderWindow))
	if err != nil {
		return err
	}
	defer zr.Close()

	if err := extractTar(zr, dest, force); err != nil {
		return fmt.Errorf("%w\n(extraction stopped; files already written to %s may be incomplete)", err, dest)
	}
	// Read to the end so age verifies the final chunk: truncation or
	// tampering after the tar end marker is still caught.
	if _, err := io.Copy(io.Discard, zr); err != nil {
		return fmt.Errorf("integrity check failed after extraction: %w", err)
	}
	return nil
}

// Interrupt handling: main's signal handler removes this path and restores
// the terminal before exiting.
var interrupt struct {
	sync.Mutex
	path string
}

func removeOnInterrupt(path string) {
	interrupt.Lock()
	interrupt.path = path
	interrupt.Unlock()
}

func cleanupOnInterrupt() {
	interrupt.Lock()
	defer interrupt.Unlock()
	if interrupt.path != "" {
		os.Remove(interrupt.path)
	}
	restoreTerminal()
}
