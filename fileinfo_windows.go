//go:build windows

package main

import (
	"os"
	"syscall"
)

// linkCount returns the number of hard links to the file. Windows doesn't
// put it in os.FileInfo, so the file has to be opened to ask.
func linkCount(path string, _ os.FileInfo) (uint64, bool) {
	f, err := os.Open(path)
	if err != nil {
		return 0, false
	}
	defer f.Close()
	var d syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &d); err != nil {
		return 0, false
	}
	return uint64(d.NumberOfLinks), true
}

func deviceID(os.FileInfo) (uint64, bool) { return 0, false }
