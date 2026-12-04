package setup

import (
	"bytes"
	"strings"
	"testing"

	"newvpn/internal/config"
)

func TestServerMenuEditsAndSaves(t *testing.T) {
	path := t.TempDir() + "/server.json"
	in := strings.NewReader(strings.Join([]string{
		"1", ":8443",
		"4", "vpn.example.com",
		"5", "admin@example.com",
		"2", "gen",
		"11",
		"0",
	}, "\n") + "\n")
	var out bytes.Buffer
	m := newServerMenu(in, &out, path)
	m.loop()

	cfg, err := config.ReadServer(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != ":8443" || cfg.Domain != "vpn.example.com" || cfg.Email != "admin@example.com" {
		t.Fatalf("%+v", cfg)
	}
	if len(cfg.Password) < 12 {
		t.Fatalf("пароль не сгенерирован: %q", cfg.Password)
	}
	if !strings.Contains(out.String(), cfg.Password) {
		t.Fatal("сгенерированный пароль не показан")
	}
}

func TestClientMenuSaves(t *testing.T) {
	path := t.TempDir() + "/client.json"
	in := strings.NewReader(strings.Join([]string{
		"2", "vpn.example.com:443",
		"3", "correct-horse-battery",
		"4", "да",
		"1", "+", "0",
		"2", "other.example.com:443",
		"3", "second-password-xx",
		"4", "нет",
		"5",
		"0",
	}, "\n") + "\n")
	var out bytes.Buffer
	m := newClientMenu(in, &out, path)
	m.loop()
	settings, err := config.ReadSettings(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(settings.Servers) != 2 || settings.Current != 1 {
		t.Fatalf("%+v", settings)
	}
	first, second := settings.Servers[0], settings.Servers[1]
	if first.Address != "vpn.example.com:443" || first.Password != "correct-horse-battery" || !first.Tun {
		t.Fatalf("первый сервер %+v", first)
	}
	if second.Address != "other.example.com:443" || second.Password != "second-password-xx" || second.Tun {
		t.Fatalf("второй сервер %+v", second)
	}
}
