package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLegacyClientFileBecomesOneServer(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "client.json")
	old := []byte(`{
	  "server": "vpn.example.com:443",
	  "sni": "vpn.example.com",
	  "password": "correct-horse-battery",
	  "fingerprint": "chrome",
	  "tun": {"enabled": true, "address": "10.77.0.2/32", "peer": "10.77.0.1", "mtu": 1280}
	}`)
	if err := os.WriteFile(path, old, 0o600); err != nil {
		t.Fatal(err)
	}
	settings, err := ReadSettings(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(settings.Servers) != 1 || settings.Current != 0 {
		t.Fatalf("%+v", settings)
	}
	ep := settings.Servers[0]
	if ep.Address != "vpn.example.com:443" || ep.Password != "correct-horse-battery" || !ep.Tun {
		t.Fatalf("%+v", ep)
	}
	cfg := settings.Active()
	if cfg.Server != ep.Address || cfg.Tun == nil || !cfg.Tun.Enabled || cfg.Tun.Address != "" {
		t.Fatalf("%+v", cfg)
	}
}

func TestSettingsKeepSeparateServers(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "client.json")
	settings := Settings{
		Current: 1,
		Servers: []Endpoint{
			{Address: "a.example:443", Password: "correct-horse-battery", Tun: true},
			{Address: "b.example:443", Password: "second-password-xx", Tun: false},
		},
	}
	if err := SaveSettings(path, settings); err != nil {
		t.Fatal(err)
	}
	got, err := ReadSettings(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Current != 1 || len(got.Servers) != 2 {
		t.Fatalf("%+v", got)
	}
	if got.Servers[0].Password == got.Servers[1].Password || got.Servers[0].Tun == got.Servers[1].Tun {
		t.Fatalf("настройки смешались: %+v", got.Servers)
	}
	active := got.Active()
	if active.Server != "b.example:443" || active.Password != "second-password-xx" || active.Tun.Enabled {
		t.Fatalf("%+v", active)
	}
}
