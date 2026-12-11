package main

import (
	"archive/tar"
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
func Encrypt(src, out string, recipients []age.Recipient, level zstd.EncoderLevel, force bool) error {
	_, err := encrypt(src, out, recipients, level, force)
	return err
}

// encrypt is Encrypt, also returning what was archived.
func encrypt(src, out string, recipients []age.Recipient, level zstd.EncoderLevel, force bool) (archived []entry, err error) {
	src, err = filepath.Abs(src)
	if err != nil {
		return nil, err
	}
	// Archive the target of a symlinked root, not the link itself.
	if src, err = filepath.EvalSymlinks(src); err != nil {
		return nil, err
	}
	out, err = filepath.Abs(out)
	if err != nil {
		return nil, err
	}
	outInfo, statErr := os.Lstat(out)
	switch {
	case statErr == nil && !force:
		return nil, fmt.Errorf("%s already exists (use -f to overwrite)", out)
	case statErr != nil && !errors.Is(statErr, fs.ErrNotExist):
		return nil, statErr
	}

	tmp, err := os.CreateTemp(filepath.Dir(out), ".katenc-*.tmp")
	if err != nil {
		return nil, err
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
		return nil, err
	}
	zw, err := zstd.NewWriter(aw, zstd.WithEncoderLevel(level))
	if err != nil {
		return nil, err
	}
	if archived, err = writeTar(zw, src, skip); err != nil {
		zw.Close()
		return nil, err
	}
	if err = zw.Close(); err != nil {
		return nil, err
	}
	if err = aw.Close(); err != nil {
		return nil, err
	}
	if err = bw.Flush(); err != nil {
		return nil, err
	}
	if err = tmp.Sync(); err != nil {
		return nil, err
	}
	if err = tmp.Close(); err != nil {
		return nil, err
	}
	if force {
		err = os.Rename(tmp.Name(), out)
	} else {
		err = renameNoReplace(tmp.Name(), out)
	}
	if err != nil {
		return nil, err
	}
	// Make the rename itself durable before anyone deletes the source.
	if d, derr := os.Open(filepath.Dir(out)); derr == nil {
		d.Sync()
		d.Close()
	}
	return archived, nil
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

// verifyArchive decrypts and decompresses the whole file at path without
// extracting anything, and checks it holds exactly the archived entries
// with the right sizes.
func verifyArchive(path string, ids []age.Identity, archived []entry) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	ar, err := age.Decrypt(bufio.NewReaderSize(f, 1<<20), ids...)
	if err != nil {
		return err
	}
	zr, err := zstd.NewReader(ar, zstd.WithDecoderMaxWindow(maxDecoderWindow))
	if err != nil {
		return err
	}
	defer zr.Close()
	tr := tar.NewReader(zr)
	n := 0
	for ; ; n++ {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if n >= len(archived) {
			return errors.New("archive has more entries than were written")
		}
		if want := archived[n].info; want.Mode().IsRegular() && hdr.Size != want.Size() {
			return fmt.Errorf("size mismatch for %s", hdr.Name)
		}
		if _, err := io.Copy(io.Discard, tr); err != nil {
			return err
		}
	}
	if n != len(archived) {
		return fmt.Errorf("archive has %d entries, expected %d", n, len(archived))
	}
	_, err = io.Copy(io.Discard, zr) // let age authenticate the final chunk
	return err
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
