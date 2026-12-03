//go:build !darwin && !windows

package main

import "newvpn/internal/setup"

func startInteractive(path string) {
	setup.ClientMenu(path)
}
