package main

import (
	"archive/tar"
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
// as links, not followed. Paths in skip (absolute) are left out.
func writeTar(w io.Writer, src string, skip map[string]bool) error {
	tw := tar.NewWriter(w)
	base := filepath.Base(src)

	err := filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if skip[path] {
			return nil
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		name := filepath.ToSlash(filepath.Join(base, rel))

		info, err := d.Info()
		if err != nil {
			return err
		}
		var link string
		switch {
		case info.Mode().IsRegular(), info.IsDir():
		case info.Mode()&fs.ModeSymlink != 0:
			if link, err = os.Readlink(path); err != nil {
				return err
			}
		default:
			fmt.Fprintf(os.Stderr, "katenc: skipping special file %s\n", path)
			return nil
		}

		hdr, err := tar.FileInfoHeader(info, link)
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
		if info.Mode().IsRegular() {
			f, err := os.Open(path)
			if err != nil {
				return err
			}
			_, err = io.Copy(tw, f)
			f.Close()
			if err != nil {
				return fmt.Errorf("%s: %w", path, err)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return tw.Close()
}

// extractTar unpacks r into dest. It rejects entries that would land
// outside dest, never writes through symlinks, and only creates regular
// files, directories and symlinks that stay inside dest.
func extractTar(r io.Reader, dest string, force bool) error {
	dest, err := filepath.Abs(dest)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return err
	}

	type dirMeta struct {
		path string
		hdr  *tar.Header
	}
	var dirs []dirMeta

	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}

		rel := filepath.FromSlash(strings.TrimSuffix(hdr.Name, "/"))
		if !filepath.IsLocal(rel) {
			return fmt.Errorf("unsafe path in archive: %q", hdr.Name)
		}
		target := filepath.Join(dest, rel)
		if err := checkParents(dest, rel); err != nil {
			return err
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			fi, err := os.Lstat(target)
			switch {
			case err == nil && !fi.IsDir():
				return fmt.Errorf("%s exists and is not a directory", target)
			case errors.Is(err, fs.ErrNotExist):
				if err := os.Mkdir(target, 0o700); err != nil {
					return err
				}
			case err != nil:
				return err
			}
			dirs = append(dirs, dirMeta{target, hdr})

		case tar.TypeReg:
			if err := prepareTarget(target, force); err != nil {
				return err
			}
			f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if err != nil {
				return err
			}
			_, err = io.Copy(f, tr)
			if cerr := f.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return fmt.Errorf("%s: %w", target, err)
			}
			if err := os.Chmod(target, fs.FileMode(hdr.Mode)&0o777); err != nil {
				return err
			}
			_ = os.Chtimes(target, hdr.ModTime, hdr.ModTime)

		case tar.TypeSymlink:
			ln := hdr.Linkname
			resolved := filepath.Join(filepath.Dir(rel), filepath.FromSlash(ln))
			if filepath.IsAbs(ln) || !filepath.IsLocal(resolved) {
				fmt.Fprintf(os.Stderr, "katenc: skipping symlink %s -> %s (points outside archive)\n", hdr.Name, ln)
				continue
			}
			if err := prepareTarget(target, force); err != nil {
				return err
			}
			if err := os.Symlink(ln, target); err != nil {
				return err
			}

		default:
			fmt.Fprintf(os.Stderr, "katenc: skipping unsupported entry %s (type %q)\n", hdr.Name, hdr.Typeflag)
		}
	}

	// Apply directory modes last (deepest first) so read-only dirs don't
	// block extraction of their contents.
	for i := len(dirs) - 1; i >= 0; i-- {
		d := dirs[i]
		if err := os.Chmod(d.path, fs.FileMode(d.hdr.Mode)&0o777); err != nil {
			return err
		}
		_ = os.Chtimes(d.path, d.hdr.ModTime, d.hdr.ModTime)
	}
	return nil
}

// checkParents makes sure every existing directory between dest and the
// entry's parent is a real directory, not a symlink, and creates missing
// ones.
func checkParents(dest, rel string) error {
	cur := dest
	parts := strings.Split(filepath.Dir(rel), string(filepath.Separator))
	for _, p := range parts {
		if p == "." || p == "" {
			continue
		}
		cur = filepath.Join(cur, p)
		fi, err := os.Lstat(cur)
		if errors.Is(err, fs.ErrNotExist) {
			if err := os.Mkdir(cur, 0o755); err != nil {
				return err
			}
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
func prepareTarget(target string, force bool) error {
	fi, err := os.Lstat(target)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !force {
		return fmt.Errorf("%s already exists (use -f to overwrite)", target)
	}
	if fi.IsDir() {
		return fmt.Errorf("%s exists and is a directory", target)
	}
	return os.Remove(target)
}
