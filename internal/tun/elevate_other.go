//go:build !linux && !darwin

package tun

import (
	"errors"
	"fmt"
	"net"
	"os"
)

// OpenElevated на этой системе не поднимает TUN.
func OpenElevated(string, string, int, []net.IP) (*Device, func(), error) {
	return nil, nil, errors.New("полный TUN доступен на macOS и Linux; на Windows используйте локальный SOCKS или HTTP-прокси")
}

// Helper на этой системе не используется.
func Helper(args []string) (int, bool) {
	if len(args) > 0 && (args[0] == "-tun-up" || args[0] == "-tun-down") {
		fmt.Fprintln(os.Stderr, "запрос прав для TUN есть только на macOS")
		return 1, true
	}
	return 0, false
}
