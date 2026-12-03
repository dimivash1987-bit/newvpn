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
		"1", "vpn.example.com:443",
		"3", "correct-horse-battery",
		"4", "chrome",
		"11",
		"0",
	}, "\n") + "\n")
	var out bytes.Buffer
	m := newClientMenu(in, &out, path)
	m.loop()
	cfg, err := config.ReadClient(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server != "vpn.example.com:443" || cfg.Password != "correct-horse-battery" || cfg.Fingerprint != "chrome" {
		t.Fatalf("%+v", cfg)
	}
}
