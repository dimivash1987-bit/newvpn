//go:build darwin || windows

package main

import "newvpn/internal/gui"

func startInteractive(path string) {
	gui.Run(path)
}
