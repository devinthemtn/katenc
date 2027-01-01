package main

import (
	"archive/tar"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// writeTar archives src (a file or directory) into w. Entries are named
// relative to src's parent, so "dir/..." or "file.txt". Symlinks are stored
// as links, not followed. Files that are the same as any in skip (e.g. the
// output being written) are left out. It returns everything it archived,
// in walk order, so callers can later delete exactly that and nothing more.
func writeTar(w io.Writer, src string, skip []os.FileInfo) ([]entry, error) {
	base := filepath.Base(src)
	if base == string(filepath.Separator) || base == "." || base == ".." {
		return nil, fmt.Errorf("cannot archive %q: pick a named file or directory", src)
	}
	tw := tar.NewWriter(w)
	var archived []entry

	err := filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		for _, s := range skip {
			if os.SameFile(info, s) {
				return nil
			}
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		name := filepath.ToSlash(filepath.Join(base, rel))

		var link string
		switch {
		case info.Mode().IsRegular(), info.IsDir():
		case info.Mode()&fs.ModeSymlink != 0:
			if link, err = os.Readlink(path); err != nil {
				return err
			}
		default:
			warnf("skipping special file %s", path)
			return nil
		}

		hdr, err := tar.FileInfoHeader(info, filepath.ToSlash(link)) // tar uses "/", also on Windows
		if err != nil {
			return err
		}
		hdr.Name = name
		if info.IsDir() {
			hdr.Name += "/"
		}
		// Don't leak local account details into the archive.
		hdr.Uid, hdr.Gid, hdr.Uname, hdr.Gname = 0, 0, "", ""
		hdr.Format = tar.FormatPAX

		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		e := entry{path: path, info: info, name: hdr.Name, typeflag: hdr.Typeflag, link: hdr.Linkname}
		if info.Mode().IsRegular() {
			f, err := os.Open(path)
			if err != nil {
				return err
			}
			h := sha256.New()
			n, err := io.CopyN(io.MultiWriter(tw, h), f, hdr.Size)
			f.Close()
			if err == io.EOF || (err == nil && n != hdr.Size) {
				return fmt.Errorf("%s: file shrank while being archived", path)
			}
			if err != nil {
				return fmt.Errorf("%s: %w", path, err)
			}
			h.Sum(e.sum[:0])
		}
		archived = append(archived, e)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return archived, tw.Close()
}

// extractTar unpacks r into dest. The archive is untrusted, so:
//   - entries must be local paths (no absolute paths, no "..", not dest itself)
//   - nothing is ever written through a symlink
//   - symlinks are created last, and any whose target resolves outside dest,
//     even through a chain of other symlinks, is removed
//   - only regular files, directories and symlinks are created; modes are
//     limited to 0777 (no setuid/setgid/sticky) and the umask is applied
//   - the modes of directories that already existed are never changed
func extractTar(r io.Reader, dest string, force bool) error {
	dest, err := filepath.Abs(dest)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return err
	}
	x := &extractor{dest: dest, force: force, umask: getUmask(), created: map[string]bool{}}

	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if err := x.entry(hdr, tr); err != nil {
			return err
		}
	}
	if err := x.finishSymlinks(); err != nil {
		return err
	}
	return x.finishDirs()
}

type extractor struct {
	dest    string
	force   bool
	umask   fs.FileMode
	created map[string]bool // directories this extraction created

	dirs  []*tar.Header // directory entries, in archive order
	links []*tar.Header // symlinks, created after everything else
}

func (x *extractor) entry(hdr *tar.Header, body io.Reader) error {
	rel := filepath.FromSlash(strings.TrimSuffix(hdr.Name, "/"))
	if !filepath.IsLocal(rel) {
		return fmt.Errorf("unsafe path in archive: %q", hdr.Name)
	}
	rel = filepath.Clean(rel)
	if rel == "." {
		if hdr.Typeflag == tar.TypeDir {
			return nil // never touch dest itself
		}
		return fmt.Errorf("unsafe path in archive: %q", hdr.Name)
	}
	if err := x.mkParents(rel); err != nil {
		return err
	}
	target := filepath.Join(x.dest, rel)

	switch hdr.Typeflag {
	case tar.TypeDir:
		fi, err := os.Lstat(target)
		switch {
		case err == nil && !fi.IsDir():
			return fmt.Errorf("%s exists and is not a directory", target)
		case errors.Is(err, fs.ErrNotExist):
			// Owner-writable while extracting; the real mode is applied at the end.
			if err := os.Mkdir(target, 0o700); err != nil {
				return err
			}
			x.created[target] = true
		case err != nil:
			return err
		}
		x.dirs = append(x.dirs, hdr)

	case tar.TypeReg:
		if err := x.prepareTarget(target); err != nil {
			return err
		}
		// O_EXCL never follows a symlink; the kernel applies the umask.
		f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, fs.FileMode(hdr.Mode)&0o777)
		if err != nil {
			return err
		}
		_, err = io.Copy(f, body)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return fmt.Errorf("%s: %w", target, err)
		}
		_ = os.Chtimes(target, hdr.ModTime, hdr.ModTime)

	case tar.TypeSymlink:
		ln := hdr.Linkname
		if ln == "" || filepath.IsAbs(ln) || !filepath.IsLocal(filepath.Join(filepath.Dir(rel), filepath.FromSlash(ln))) {
			warnf("skipping symlink %s -> %s (points outside the archive)", hdr.Name, ln)
			return nil
		}
		x.links = append(x.links, hdr)

	default:
		warnf("skipping unsupported entry %s (type %q)", hdr.Name, hdr.Typeflag)
	}
	return nil
}

func (x *extractor) finishSymlinks() error {
	var made []string
	for _, hdr := range x.links {
		rel := filepath.Clean(filepath.FromSlash(hdr.Name))
		// Re-check: earlier symlinks now exist and must not be traversed.
		if err := x.mkParents(rel); err != nil {
			return err
		}
		target := filepath.Join(x.dest, rel)
		if err := x.prepareTarget(target); err != nil {
			return err
		}
		if err := os.Symlink(filepath.FromSlash(hdr.Linkname), target); err != nil {
			return err
		}
		made = append(made, rel)
	}
	// A link that is fine alone can escape through another link (a -> b/..,
	// b -> ..). Check against the final tree, until nothing more is removed.
	for changed := true; changed; {
		changed = false
		kept := made[:0]
		for _, rel := range made {
			if err := x.linkStaysInside(rel); err != nil {
				warnf("removing symlink %s: %v", filepath.ToSlash(rel), err)
				if err := os.Remove(filepath.Join(x.dest, rel)); err != nil {
					return err
				}
				changed = true
				continue
			}
			kept = append(kept, rel)
		}
		made = kept
	}
	return nil
}

func (x *extractor) finishDirs() error {
	// Deepest first, so read-only parents don't block their children.
	for i := len(x.dirs) - 1; i >= 0; i-- {
		hdr := x.dirs[i]
		path := filepath.Join(x.dest, filepath.Clean(filepath.FromSlash(strings.TrimSuffix(hdr.Name, "/"))))
		if !x.created[path] {
			continue
		}
		if err := os.Chmod(path, fs.FileMode(hdr.Mode)&0o777&^x.umask); err != nil {
			return err
		}
		_ = os.Chtimes(path, hdr.ModTime, hdr.ModTime)
	}
	return nil
}

var errEscapes = errors.New("target resolves outside the destination")

// linkStaysInside follows the symlink at dest/rel through any further
// symlinks on disk and reports whether it ever leaves dest.
func (x *extractor) linkStaysInside(rel string) error {
	cur := splitPath(filepath.Dir(rel))
	queue := []string{filepath.Base(rel)} // start by following the link itself
	for hops := 0; len(queue) > 0; {
		c := queue[0]
		queue = queue[1:]
		switch c {
		case "", ".", string(filepath.Separator):
			continue
		case "..":
			if len(cur) == 0 {
				return errEscapes
			}
			cur = cur[:len(cur)-1]
			continue
		}
		cur = append(cur, c)
		p := filepath.Join(append([]string{x.dest}, cur...)...)
		fi, err := os.Lstat(p)
		if err != nil || fi.Mode()&fs.ModeSymlink == 0 {
			continue // missing or a real file/dir: resolve the rest lexically
		}
		if hops++; hops > 40 {
			return errors.New("too many levels of symlinks")
		}
		t, err := os.Readlink(p)
		if err != nil {
			return err
		}
		if filepath.IsAbs(t) {
			return errEscapes
		}
		cur = cur[:len(cur)-1]
		queue = append(splitPath(t), queue...)
	}
	return nil
}

// splitPath splits p into components WITHOUT cleaning it: "a/.." must stay
// two components, because a may be a symlink and ".." then leaves its target.
func splitPath(p string) []string {
	var out []string
	for _, c := range strings.Split(filepath.FromSlash(p), string(filepath.Separator)) {
		if c != "" && c != "." {
			out = append(out, c)
		}
	}
	return out
}

// mkParents makes sure every directory between dest and the entry's parent
// is a real directory, not a symlink, creating missing ones.
func (x *extractor) mkParents(rel string) error {
	cur := x.dest
	for _, p := range splitPath(filepath.Dir(rel)) {
		cur = filepath.Join(cur, p)
		fi, err := os.Lstat(cur)
		if errors.Is(err, fs.ErrNotExist) {
			if err := os.Mkdir(cur, 0o755); err != nil {
				return err
			}
			x.created[cur] = true
			continue
		}
		if err != nil {
			return err
		}
		if !fi.IsDir() {
			return fmt.Errorf("refusing to extract through non-directory %s", cur)
		}
	}
	return nil
}

// prepareTarget handles a target path that already exists.
func (x *extractor) prepareTarget(target string) error {
	fi, err := os.Lstat(target)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !x.force {
		return fmt.Errorf("%s already exists (use -f to overwrite)", target)
	}
	if fi.IsDir() {
		return fmt.Errorf("%s exists and is a directory", target)
	}
	return os.Remove(target)
}

func warnf(format string, args ...any) {
	fmt.Fprintln(os.Stderr, "katenc: warning: "+escapeControl(fmt.Sprintf(format, args...)))
}
