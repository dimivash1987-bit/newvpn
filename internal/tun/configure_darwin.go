//go:build darwin

package tun

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

func ConfigureServer(string, string, int) error {
	return errors.New("TUN сервера поддерживается на Linux")
}

func EnableNAT(string, string) (func(), error) {
	return nil, errors.New("NAT настраивается на Linux")
}

func ConfigureClient(ifname, localCIDR, peer string, mtu int) error {
	if err := requireRoot(); err != nil {
		return err
	}
	local, err := hostIP(localCIDR)
	if err != nil {
		return err
	}
	peerIP, err := hostIP(peer)
	if err != nil {
		return err
	}
	if mtu <= 0 {
		mtu = 1280
	}
	return run("ifconfig", ifname, "inet", local, peerIP, "mtu", strconv.Itoa(mtu), "up")
}

func InstallClientRoutes(ifname string, serverIPs []net.IP) (func(), error) {
	if err := requireRoot(); err != nil {
		return nil, err
	}
	gw, err := darwinGateway()
	if err != nil {
		return nil, err
	}
	var added [][]string
	add := func(args ...string) error {
		if err := run(append([]string{"route", "add"}, args...)...); err != nil {
			return err
		}
		added = append(added, args)
		return nil
	}
	for _, ip := range serverIPs {
		if ip.To4() == nil {
			continue
		}
		if err := add("-host", ip.String(), gw); err != nil {
			cleanup(added)
			return nil, err
		}
	}
	for _, pair := range [][2]string{{"0.0.0.0", "128.0.0.0"}, {"128.0.0.0", "128.0.0.0"}} {
		if err := add("-net", pair[0], "-netmask", pair[1], "-interface", ifname); err != nil {
			cleanup(added)
			return nil, err
		}
	}
	return func() { cleanup(added) }, nil
}

func cleanup(added [][]string) {
	for i := len(added) - 1; i >= 0; i-- {
		args := append([]string{"route", "delete"}, added[i]...)
		_ = run(args...)
	}
}

func darwinGateway() (string, error) {
	out, err := exec.Command("route", "-n", "get", "default").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("route: %w: %s", err, out)
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "gateway:" {
			return fields[1], nil
		}
	}
	return "", errors.New("не найден маршрут по умолчанию")
}

func requireRoot() error {
	if os.Geteuid() != 0 {
		return errors.New("для TUN запустите клиент через sudo")
	}
	return nil
}

func hostIP(s string) (string, error) {
	if ip, _, err := net.ParseCIDR(s); err == nil {
		return ip.String(), nil
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return "", fmt.Errorf("некорректный адрес %s", s)
	}
	return ip.String(), nil
}

func run(args ...string) error {
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}
