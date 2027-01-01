//go:build unix

package main

import (
	"os"
	"syscall"
)

// linkCount returns the number of hard links to the file.
func linkCount(_ string, fi os.FileInfo) (uint64, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return uint64(st.Nlink), true
}

// deviceID returns the ID of the filesystem holding the file.
func deviceID(fi os.FileInfo) (uint64, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return uint64(st.Dev), true
}
