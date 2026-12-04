//go:build darwin

package tun

import (
	"strings"
	"testing"
)

func TestShellScriptQuotesAndRollsBack(t *testing.T) {
	script := shellScript([][]string{
		{"ifconfig", "utun4", "inet", "10.77.0.2", "10.77.0.1", "mtu", "1280", "up"},
		{"route", "add", "-host", "1.2.3.4", "10.0.0.1"},
		{"route", "add", "-net", "0.0.0.0", "-netmask", "128.0.0.0", "-interface", "utun4"},
	}, true)
	if !strings.Contains(script, "'ifconfig' 'utun4'") {
		t.Fatalf("адрес не экранирован:\n%s", script)
	}
	if !strings.Contains(script, "'route' 'delete' '-host' '1.2.3.4' '10.0.0.1'") {
		t.Fatalf("нет отката маршрута до сервера:\n%s", script)
	}
	quoted := shellJoin([]string{"it's"})
	if quoted != `'it'\''s'` {
		t.Fatalf("кавычки: %s", quoted)
	}
	apple := appleQuote("a\"b\\c")
	if apple != `"a\"b\\c"` {
		t.Fatalf("AppleScript: %s", apple)
	}
}

func TestGatewayIgnoresTunnel(t *testing.T) {
	gw, iface, ok := parseRouteDefault("   gateway: 10.77.0.1\n  interface: utun4\n")
	if !ok || gw != "10.77.0.1" || iface != "utun4" {
		t.Fatalf("разбор route: %q %q %v", gw, iface, ok)
	}
	if gatewayUsable(gw, iface) {
		t.Fatal("шлюз через utun принят")
	}
	if gw, iface, ok := parseRouteDefault("    gateway: 192.168.0.1\n  interface: en0\n"); !ok || !gatewayUsable(gw, iface) {
		t.Fatalf("обычный шлюз отклонён: %q %q", gw, iface)
	}
	got, ok := parseNetstatDefault("default            192.168.0.1        UGSc           en0\n0/1                utun4              USc            utun4\n")
	if !ok || got != "192.168.0.1" {
		t.Fatalf("netstat: %q %v", got, ok)
	}
	if _, ok := parseNetstatDefault("default            utun4              USc            utun4\n"); ok {
		t.Fatal("default через utun принят")
	}
	if _, _, ok := parseRouteDefault("  interface: utun12\n"); ok {
		t.Fatal("маршрут без шлюза принят")
	}
	got, ok = parseNetstatDefault("default            link#39            UCSg               utun12\ndefault            192.168.0.1        UGScIg                en0\n")
	if !ok || got != "192.168.0.1" {
		t.Fatalf("запасной шлюз: %q %v", got, ok)
	}
}

func TestShellScriptCleanupDoesNotStop(t *testing.T) {
	script := shellScript([][]string{
		{"route", "delete", "-host", "1.2.3.4", "10.0.0.1"},
		{"route", "delete", "-net", "0.0.0.0", "-netmask", "128.0.0.0", "-interface", "utun4"},
	}, false)
	if strings.Count(script, "|| true") != 2 {
		t.Fatalf("снятие маршрутов должно продолжаться после ошибки:\n%s", script)
	}
}
