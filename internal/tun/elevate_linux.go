//go:build linux

package tun

import (
	"fmt"
	"net"
	"os"
)

// OpenElevated создаёт TUN и назначает маршруты. На Linux для этого нужен root.
func OpenElevated(localCIDR, peer string, mtu int, serverIPs []net.IP) (*Device, func(), error) {
	dev, err := Open("")
	if err != nil {
		return nil, nil, err
	}
	cleanup, err := SetupClient(dev.Name(), localCIDR, peer, mtu, serverIPs)
	if err != nil {
		_ = dev.Close()
		return nil, nil, err
	}
	return dev, cleanup, nil
}

// Helper на Linux не используется: клиент запускают через sudo.
func Helper(args []string) (int, bool) {
	if len(args) > 0 && (args[0] == "-tun-up" || args[0] == "-tun-down") {
		fmt.Fprintln(os.Stderr, "запрос прав для TUN есть только на macOS")
		return 1, true
	}
	return 0, false
}
