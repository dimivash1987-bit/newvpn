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
	cmd, err := ifconfigCmd(ifname, localCIDR, peer, mtu)
	if err != nil {
		return err
	}
	return runAll([][]string{cmd}, promptTunOn, true)
}

func InstallClientRoutes(ifname string, serverIPs []net.IP) (func(), error) {
	add, del, err := routeCmds(ifname, serverIPs)
	if err != nil {
		return nil, err
	}
	if err := runAll(add, promptTunOn, true); err != nil {
		return nil, err
	}
	return func() { _ = runAll(del, promptTunOff, false) }, nil
}

// SetupClient назначает адрес и маршруты одним запросом прав.
// Если процесс уже запущен администратором, диалог не показывается.
func SetupClient(ifname, localCIDR, peer string, mtu int, serverIPs []net.IP) (func(), error) {
	cmd, err := ifconfigCmd(ifname, localCIDR, peer, mtu)
	if err != nil {
		return nil, err
	}
	add, del, err := routeCmds(ifname, serverIPs)
	if err != nil {
		return nil, err
	}
	cmds := append([][]string{cmd}, add...)
	if err := runAll(cmds, promptTunOn, true); err != nil {
		return nil, err
	}
	return func() { _ = runAll(del, promptTunOff, false) }, nil
}

const (
	promptTunOn  = "newvpn запрашивает пароль администратора, чтобы включить TUN"
	promptTunOff = "newvpn запрашивает пароль администратора, чтобы выключить TUN"
)

func ifconfigCmd(ifname, localCIDR, peer string, mtu int) ([]string, error) {
	local, err := hostIP(localCIDR)
	if err != nil {
		return nil, err
	}
	peerIP, err := hostIP(peer)
	if err != nil {
		return nil, err
	}
	if mtu <= 0 {
		mtu = 1280
	}
	return []string{"ifconfig", ifname, "inet", local, peerIP, "mtu", strconv.Itoa(mtu), "up"}, nil
}

func routeCmds(ifname string, serverIPs []net.IP) (add, del [][]string, err error) {
	gw, err := darwinGateway()
	if err != nil {
		return nil, nil, err
	}
	var ips []string
	for _, ip := range serverIPs {
		if v4 := ip.To4(); v4 != nil {
			ips = append(ips, v4.String())
		}
	}
	add, del = routeLists(ifname, gw, ips)
	return add, del, nil
}

func routeLists(ifname, gw string, serverIPs []string) (add, del [][]string) {
	var specs [][]string
	for _, ip := range serverIPs {
		if ip == "" {
			continue
		}
		specs = append(specs, []string{"-host", ip, gw})
	}
	specs = append(specs,
		[]string{"-net", "0.0.0.0", "-netmask", "128.0.0.0", "-interface", ifname},
		[]string{"-net", "128.0.0.0", "-netmask", "128.0.0.0", "-interface", ifname},
	)
	for _, spec := range specs {
		add = append(add, append([]string{"route", "add"}, spec...))
		del = append([][]string{append([]string{"route", "delete"}, spec...)}, del...)
	}
	return add, del
}

func darwinGateway() (string, error) {
	out, err := exec.Command("route", "-n", "get", "default").CombinedOutput()
	if err == nil {
		gw, iface, ok := parseRouteDefault(string(out))
		if ok && gatewayUsable(gw, iface) {
			return gw, nil
		}
	}
	table, err2 := exec.Command("netstat", "-rn", "-f", "inet").CombinedOutput()
	if err2 == nil {
		if gw, ok := parseNetstatDefault(string(table)); ok {
			return gw, nil
		}
	}
	if err != nil {
		return "", fmt.Errorf("route: %w: %s", err, out)
	}
	return "", errors.New("не найден маршрут по умолчанию")
}

func parseRouteDefault(out string) (gw, iface string, ok bool) {
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "gateway:":
			gw = fields[1]
		case "interface:":
			iface = fields[1]
		}
	}
	return gw, iface, gw != ""
}

func parseNetstatDefault(out string) (string, bool) {
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[0] != "default" {
			continue
		}
		if gatewayUsable(fields[1], fields[3]) {
			return fields[1], true
		}
	}
	return "", false
}

func gatewayUsable(gw, iface string) bool {
	return validIPv4(gw) && !strings.HasPrefix(iface, "utun")
}

func runAll(cmds [][]string, prompt string, rollback bool) error {
	if len(cmds) == 0 {
		return nil
	}
	if os.Geteuid() == 0 {
		var undo [][]string
		for _, cmd := range cmds {
			if err := run(cmd...); err != nil {
				for i := len(undo) - 1; i >= 0; i-- {
					_ = run(undo[i]...)
				}
				return err
			}
			if rollback && len(cmd) >= 2 && cmd[0] == "route" && cmd[1] == "add" {
				undo = append(undo, append([]string{"route", "delete"}, cmd[2:]...))
			}
		}
		return nil
	}
	script := shellScript(cmds, rollback)
	source := "do shell script " + appleQuote(script) + " with administrator privileges with prompt " + appleQuote(prompt)
	out, err := exec.Command("osascript", "-e", source).CombinedOutput()
	if err == nil {
		return nil
	}
	text := strings.TrimSpace(string(out))
	if strings.Contains(text, "-128") || strings.Contains(strings.ToLower(text), "canceled") || strings.Contains(text, "отмен") {
		return errors.New("запрос прав администратора отменён")
	}
	if text == "" {
		text = err.Error()
	}
	return fmt.Errorf("не удалось настроить TUN: %s", text)
}

func shellScript(cmds [][]string, rollback bool) string {
	var b strings.Builder
	var undo []string
	for _, cmd := range cmds {
		line := shellJoin(cmd)
		if !rollback {
			fmt.Fprintf(&b, "%s || true\n", line)
			continue
		}
		if len(undo) == 0 {
			fmt.Fprintf(&b, "%s || exit 1\n", line)
		} else {
			fmt.Fprintf(&b, "%s || { %s exit 1; }\n", line, strings.Join(undo, " "))
		}
		if len(cmd) >= 2 && cmd[0] == "route" && cmd[1] == "add" {
			del := shellJoin(append([]string{"route", "delete"}, cmd[2:]...)) + " || true;"
			undo = append([]string{del}, undo...)
		}
	}
	return b.String()
}

func shellJoin(args []string) string {
	quoted := make([]string, len(args))
	for i, arg := range args {
		quoted[i] = "'" + strings.ReplaceAll(arg, "'", `'\''`) + "'"
	}
	return strings.Join(quoted, " ")
}

func appleQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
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
