package main

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Secure deletion is best effort. Overwriting in place reliably destroys
// data only where the filesystem rewrites the same blocks: typically ext4
// (data=ordered) or XFS on a spinning disk. SSDs (wear levelling),
// copy-on-write or log-structured filesystems (btrfs, ZFS, APFS, F2FS),
// snapshots, backups, swap and virtual disks can all keep old copies. Full-
// disk encryption is the real protection; this removes the easy copies.

// entry is a filesystem object to delete, with the info it had when it was
// chosen, so a later change can be detected and the object kept.
type entry struct {
	path string
	info os.FileInfo

	// What writeTar stored for it, for verifyArchive. Unset by plain shred.
	name     string
	typeflag byte
	link     string            // symlink target
	sum      [sha256.Size]byte // contents of a regular file
}

type shredOptions struct {
	passes int // random overwrite passes for regular files (>= 1)
}

type shredResult struct {
	files, links, dirs int
	bytes              int64
	kept               []string // left in place, with the reason
}

func (r *shredResult) keep(path, reason string) {
	r.kept = append(r.kept, path+": "+reason)
}

// collectForShred walks root without following symlinks or crossing into
// other filesystems, returning everything under it in walk order.
func collectForShred(root string) ([]entry, error) {
	rootInfo, err := os.Lstat(root)
	if err != nil {
		return nil, err
	}
	rootDev, haveDev := deviceID(rootInfo)
	var out []entry
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if d.IsDir() && path != root && haveDev {
			if dev, ok := deviceID(info); ok && dev != rootDev {
				warnf("not descending into %s: it is on a different filesystem", path)
				return filepath.SkipDir
			}
		}
		out = append(out, entry{path: path, info: info})
		return nil
	})
	return out, err
}

// shredEntries destroys entries: regular files are overwritten, then
// removed; symlinks are removed (never followed); directories are removed
// last, deepest first, and only if empty. Anything that changed since it
// was recorded is kept.
func shredEntries(entries []entry, opt shredOptions) (*shredResult, error) {
	if opt.passes < 1 {
		opt.passes = 1
	}
	res := &shredResult{}
	var dirs []entry
	for _, e := range entries {
		cur, err := os.Lstat(e.path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return res, err
		}
		if !os.SameFile(cur, e.info) || cur.Mode().Type() != e.info.Mode().Type() {
			res.keep(e.path, "replaced since it was archived")
			continue
		}
		switch {
		case cur.IsDir():
			dirs = append(dirs, e)
		case cur.Mode()&fs.ModeSymlink != 0:
			if err := os.Remove(e.path); err != nil {
				return res, err
			}
			res.links++
		case cur.Mode().IsRegular():
			if cur.Size() != e.info.Size() || !cur.ModTime().Equal(e.info.ModTime()) {
				res.keep(e.path, "modified since it was archived")
				continue
			}
			n, ok := linkCount(e.path, cur)
			if !ok {
				res.keep(e.path, "can't tell whether it has other hard links")
				continue
			}
			if n > 1 {
				// Overwriting would also destroy the other hard links' data.
				if err := os.Remove(e.path); err != nil {
					return res, err
				}
				res.keep(e.path, fmt.Sprintf("has %d hard links: removed this name but did not overwrite the data", n))
				continue
			}
			if err := shredFile(e.path, cur, opt.passes); err != nil {
				return res, fmt.Errorf("%s: %w", e.path, err)
			}
			res.files++
			res.bytes += cur.Size()
		default:
			res.keep(e.path, "special file, not deleted")
		}
	}
	// Deepest first so children go before parents.
	sort.SliceStable(dirs, func(i, j int) bool {
		return strings.Count(dirs[i].path, string(filepath.Separator)) > strings.Count(dirs[j].path, string(filepath.Separator))
	})
	for _, d := range dirs {
		if err := os.Remove(d.path); err != nil {
			res.keep(d.path, "directory not empty, left in place")
			continue
		}
		res.dirs++
	}
	return res, nil
}

// shredFile overwrites a regular file with random data, flushes it to disk,
// truncates it, renames it to a random name (to scrub the old name from the
// directory) and removes it.
func shredFile(path string, want os.FileInfo, passes int) error {
	if want.Mode().Perm()&0o200 == 0 {
		// Read-only files are deletable by their owner; allow the overwrite.
		if err := os.Chmod(path, 0o600); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	// Guard against the path being swapped (e.g. for a symlink) between the
	// Lstat and the open: we must be writing to the file we checked.
	got, err := f.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(got, want) {
		return errors.New("file was replaced while shredding; left untouched")
	}

	size := got.Size()
	buf := make([]byte, 1<<20)
	for p := 0; p < passes; p++ {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return err
		}
		for remaining := size; remaining > 0; {
			n := int64(len(buf))
			if remaining < n {
				n = remaining
			}
			if _, err := rand.Read(buf[:n]); err != nil {
				return err
			}
			if _, err := f.Write(buf[:n]); err != nil {
				return err
			}
			remaining -= n
		}
		if err := f.Sync(); err != nil {
			return err
		}
	}
	if err := f.Truncate(0); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}

	// Rename before removing so the original name doesn't linger in the
	// directory's free slots. Best effort: fall back to removing in place.
	target := path
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err == nil {
		tmp := filepath.Join(filepath.Dir(path), "."+hex.EncodeToString(rnd[:]))
		if err := os.Rename(path, tmp); err == nil {
			target = tmp
		}
	}
	return os.Remove(target)
}

// refuseDangerousTarget blocks shredding the filesystem root, the home
// directory, or any directory containing it.
func refuseDangerousTarget(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		abs = resolved
	}
	if abs == filepath.VolumeName(abs)+string(filepath.Separator) {
		return fmt.Errorf("refusing to shred the filesystem root %s", abs)
	}
	target, err := os.Stat(abs)
	if err != nil {
		return nil // nothing there to protect; the caller reports it
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	homes := []string{home}
	if h, err := filepath.EvalSymlinks(home); err == nil && h != home {
		homes = append(homes, h)
	}
	// Walk up from home comparing file identity rather than names, so
	// case-insensitive filesystems can't defeat it.
	for _, h := range homes {
		for p := filepath.Clean(h); ; p = filepath.Dir(p) {
			if fi, err := os.Stat(p); err == nil && os.SameFile(fi, target) {
				return fmt.Errorf("refusing to shred %s: it is or contains your home directory", abs)
			}
			if p == filepath.Dir(p) {
				break
			}
		}
	}
	return nil
}

func summarizeEntries(entries []entry) (files int, bytes int64) {
	for _, e := range entries {
		if e.info.Mode().IsRegular() {
			files++
			bytes += e.info.Size()
		}
	}
	return
}

// confirm asks a yes/no question on the terminal. With no terminal it
// returns an error, so scripts must pass -y explicitly.
func confirm(question string) (bool, error) {
	in, out, done, err := openTerminal()
	if err != nil {
		return false, errors.New("no terminal to confirm deletion; pass -y to delete without asking")
	}
	defer done()
	fmt.Fprintf(out, "%s [y/N] ", question)
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && line == "" {
		return false, err
	}
	a := strings.ToLower(strings.TrimSpace(line))
	return a == "y" || a == "yes", nil
}

func reportShred(res *shredResult) {
	fmt.Fprintf(os.Stderr, "shredded %d file(s) (%s), removed %d symlink(s) and %d director(ies)\n",
		res.files, humanBytes(res.bytes), res.links, res.dirs)
	for _, k := range res.kept {
		warnf("kept %s", k)
	}
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
