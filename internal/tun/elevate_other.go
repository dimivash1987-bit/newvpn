//go:build !linux && !darwin && !windows

package tun

import (
	"errors"
	"fmt"
	"net"
	"os"
)

// NeedsElevation на этой системе ложно.
func NeedsElevation() bool { return false }

// OpenElevated на этой системе не поднимает TUN.
func OpenElevated(string, string, int, []net.IP) (*Device, func(), error) {
	return nil, nil, errors.New("полный TUN доступен на macOS, Windows и Linux")
}

// Helper на этой системе не используется.
func Helper(args []string) (int, bool) {
	if len(args) > 0 && (args[0] == "-tun-up" || args[0] == "-tun-down") {
		fmt.Fprintln(os.Stderr, "запрос прав для TUN есть на macOS и Windows")
		return 1, true
	}
	return 0, false
}
