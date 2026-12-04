//go:build !linux && !darwin && !windows

package tun

import (
	"errors"
	"net"
)

func ConfigureServer(string, string, int) error {
	return errors.New("TUN сервера поддерживается на Linux")
}

func EnableNAT(string, string) (func(), error) {
	return nil, errors.New("NAT настраивается на Linux")
}

func SetupClient(string, string, string, int, []net.IP) (func(), error) {
	return nil, errors.New("полный TUN доступен на macOS, Windows и Linux")
}

func ConfigureClient(string, string, string, int) error {
	return errors.New("полный TUN доступен на macOS, Windows и Linux")
}

func InstallClientRoutes(string, []net.IP) (func(), error) {
	return nil, errors.New("полный TUN доступен на macOS, Windows и Linux")
}
