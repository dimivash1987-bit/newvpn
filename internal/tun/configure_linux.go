//go:build linux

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

func ConfigureServer(ifname, cidr string, mtu int) error {
	if err := requireRoot(); err != nil {
		return err
	}
	if mtu <= 0 {
		mtu = 1280
	}
	if _, _, err := net.ParseCIDR(cidr); err != nil {
		return fmt.Errorf("адрес TUN %s: %w", cidr, err)
	}
	steps := [][]string{
		{"ip", "link", "set", "dev", ifname, "mtu", strconv.Itoa(mtu)},
		{"ip", "addr", "add", cidr, "dev", ifname},
		{"ip", "link", "set", "dev", ifname, "up"},
	}
	for _, step := range steps {
		if err := run(step...); err != nil {
			return err
		}
	}
	return nil
}

func EnableNAT(ifname, cidr string) (func(), error) {
	if err := requireRoot(); err != nil {
		return nil, err
	}
	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}
	if err := run("sysctl", "-w", "net.ipv4.ip_forward=1"); err != nil {
		return nil, err
	}
	natArgs := []string{"POSTROUTING", "-s", network.String(), "-j", "MASQUERADE"}
	fwdIn := []string{"FORWARD", "-i", ifname, "-j", "ACCEPT"}
	fwdOut := []string{"FORWARD", "-o", ifname, "-j", "ACCEPT"}
	if err := iptablesEnsure("nat", natArgs...); err != nil {
		return nil, err
	}
	if err := iptablesEnsure("", fwdIn...); err != nil {
		return nil, err
	}
	if err := iptablesEnsure("", fwdOut...); err != nil {
		return nil, err
	}
	cleanup := func() {
		_ = iptablesDelete("nat", natArgs...)
		_ = iptablesDelete("", fwdIn...)
		_ = iptablesDelete("", fwdOut...)
	}
	return cleanup, nil
}

func SetupClient(ifname, localCIDR, peer string, mtu int, serverIPs []net.IP) (func(), error) {
	if err := ConfigureClient(ifname, localCIDR, peer, mtu); err != nil {
		return nil, err
	}
	return InstallClientRoutes(ifname, serverIPs)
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
	if err := run("ip", "addr", "add", local, "peer", peerIP, "dev", ifname); err != nil {
		return err
	}
	return run("ip", "link", "set", "dev", ifname, "mtu", strconv.Itoa(mtu), "up")
}

func InstallClientRoutes(ifname string, serverIPs []net.IP) (func(), error) {
	if err := requireRoot(); err != nil {
		return nil, err
	}
	gw, err := linuxGateway()
	if err != nil {
		return nil, err
	}
	var added [][]string
	add := func(args ...string) error {
		if err := run(append([]string{"ip", "route", "add"}, args...)...); err != nil {
			return err
		}
		added = append(added, args)
		return nil
	}
	for _, ip := range serverIPs {
		if ip.To4() == nil {
			continue
		}
		if err := add(ip.String()+"/32", "via", gw); err != nil {
			cleanupRoutes(added)
			return nil, err
		}
	}
	for _, prefix := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		if err := add(prefix, "dev", ifname); err != nil {
			cleanupRoutes(added)
			return nil, err
		}
	}
	return func() { cleanupRoutes(added) }, nil
}

func cleanupRoutes(added [][]string) {
	for i := len(added) - 1; i >= 0; i-- {
		_ = run(append([]string{"ip", "route", "del"}, added[i]...)...)
	}
}

func linuxGateway() (string, error) {
	out, err := exec.Command("ip", "route", "show", "default").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("ip route: %w: %s", err, out)
	}
	fields := strings.Fields(string(out))
	for i := 0; i < len(fields)-1; i++ {
		if fields[i] == "via" {
			return fields[i+1], nil
		}
	}
	return "", errors.New("не найден маршрут по умолчанию")
}

func iptablesEnsure(table string, args ...string) error {
	if err := exec.Command("iptables", append(tableArgs(table), append([]string{"-C"}, args...)...)...).Run(); err == nil {
		return nil
	}
	return run(append([]string{"iptables"}, append(tableArgs(table), append([]string{"-A"}, args...)...)...)...)
}

func iptablesDelete(table string, args ...string) error {
	return run(append([]string{"iptables"}, append(tableArgs(table), append([]string{"-D"}, args...)...)...)...)
}

func tableArgs(table string) []string {
	if table == "" {
		return nil
	}
	return []string{"-t", table}
}

func requireRoot() error {
	if os.Geteuid() != 0 {
		return errors.New("для TUN нужны права администратора")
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
		return fmt.Errorf("%s: %w: %s", strings.Join(args, " "), err, bytesTrim(out))
	}
	return nil
}

func bytesTrim(b []byte) string {
	return strings.TrimSpace(string(b))
}
