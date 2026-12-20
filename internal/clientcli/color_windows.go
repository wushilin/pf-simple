package clientcli

import (
	"os"

	"golang.org/x/sys/windows"
)

// enableColor makes a Windows console understand color codes, and reports
// whether it does.
func enableColor(f *os.File) bool {
	h := windows.Handle(f.Fd())
	var mode uint32
	if windows.GetConsoleMode(h, &mode) != nil {
		return false
	}
	return windows.SetConsoleMode(h, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING) == nil
}
