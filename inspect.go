package main

import (
	"archive/tar"
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"

	"filippo.io/age"
)

// listArchive prints the entries of the archive at path to w without
// extracting anything.
func listArchive(w io.Writer, path string, ids []age.Identity) error {
	r, done, err := openArchive(path, ids)
	if err != nil {
		return err
	}
	defer done()
	bw := bufio.NewWriter(w)
	err = walkTar(r, func(hdr *tar.Header, _ io.Reader) error {
		name := printable(hdr.Name)
		switch hdr.Typeflag {
		case tar.TypeSymlink:
			name += " -> " + printable(hdr.Linkname)
		case tar.TypeLink:
			name += " link to " + printable(hdr.Linkname)
		}
		_, err := fmt.Fprintf(bw, "%s %12d  %s  %s\n",
			hdr.FileInfo().Mode(), hdr.Size, hdr.ModTime.Local().Format("2006-01-02 15:04"), name)
		return err
	})
	if ferr := bw.Flush(); err == nil {
		err = ferr
	}
	if err != nil {
		return fmt.Errorf("%w (the listing may be incomplete)", err)
	}
	return nil
}

// checkArchive reads the archive at path to the end, writing nothing, and
// returns the number and total size of the regular files in it.
func checkArchive(path string, ids []age.Identity) (files int, bytes int64, err error) {
	r, done, err := openArchive(path, ids)
	if err != nil {
		return 0, 0, err
	}
	defer done()
	err = walkTar(r, func(hdr *tar.Header, _ io.Reader) error {
		if hdr.Typeflag == tar.TypeReg {
			files++
			bytes += hdr.Size
		}
		return nil
	})
	return files, bytes, err
}

// printable escapes control and other non-printing characters (and
// backslashes, to keep it unambiguous): names come from untrusted archives
// and could otherwise send escape codes to the terminal.
func printable(s string) string {
	q := strconv.Quote(s)
	return strings.ReplaceAll(q[1:len(q)-1], `\"`, `"`)
}
