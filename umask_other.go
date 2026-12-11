//go:build !unix

package main

import "io/fs"

func getUmask() fs.FileMode { return 0o022 }
