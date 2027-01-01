//go:build !unix && !windows

package main

import "os"

// No hard links on the remaining platforms.
func linkCount(string, os.FileInfo) (uint64, bool) { return 1, true }
func deviceID(os.FileInfo) (uint64, bool)          { return 0, false }
