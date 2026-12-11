//go:build !unix

package main

import "os"

func linkCount(os.FileInfo) (uint64, bool) { return 0, false }
func deviceID(os.FileInfo) (uint64, bool)  { return 0, false }
