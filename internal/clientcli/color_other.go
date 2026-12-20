//go:build !windows

package clientcli

import "os"

func enableColor(*os.File) bool { return true }
