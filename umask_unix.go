//go:build unix

package main

import (
	"io/fs"
	"sync"
	"syscall"
)

var umaskMu sync.Mutex

// getUmask returns the process umask. There is no read-only syscall, so set
// it and immediately restore it.
func getUmask() fs.FileMode {
	umaskMu.Lock()
	defer umaskMu.Unlock()
	m := syscall.Umask(0o022)
	syscall.Umask(m)
	return fs.FileMode(m)
}
