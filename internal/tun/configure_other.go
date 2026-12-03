//go:build !linux && !darwin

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
	return nil, errors.New("полный TUN доступен на macOS и Linux; на Windows используйте локальный SOCKS или HTTP-прокси")
}

func ConfigureClient(string, string, string, int) error {
	return errors.New("полный TUN доступен на macOS и Linux; на Windows используйте локальный SOCKS или HTTP-прокси")
}

func InstallClientRoutes(string, []net.IP) (func(), error) {
	return nil, errors.New("полный TUN доступен на macOS и Linux; на Windows используйте локальный SOCKS или HTTP-прокси")
}
