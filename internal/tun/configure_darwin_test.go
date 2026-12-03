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

func TestShellScriptCleanupDoesNotStop(t *testing.T) {
	script := shellScript([][]string{
		{"route", "delete", "-host", "1.2.3.4", "10.0.0.1"},
		{"route", "delete", "-net", "0.0.0.0", "-netmask", "128.0.0.0", "-interface", "utun4"},
	}, false)
	if strings.Count(script, "|| true") != 2 {
		t.Fatalf("снятие маршрутов должно продолжаться после ошибки:\n%s", script)
	}
}
