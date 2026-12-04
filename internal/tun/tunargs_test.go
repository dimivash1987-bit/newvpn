package tun

import "testing"

func TestParseTunArgs(t *testing.T) {
	got, err := parseTunArgs([]string{`\\.\pipe\newvpn-0123456789abcdef`, "10.77.0.2", "10.77.0.1", "1280", "1.2.3.4"})
	if err != nil {
		t.Fatal(err)
	}
	if got.MTU != 1280 || got.Local != "10.77.0.2" || len(got.Servers) != 1 || got.Servers[0] != "1.2.3.4" {
		t.Fatalf("%+v", got)
	}
	if _, err := parseTunArgs([]string{`\\.\pipe\other-0123456789abcdef`, "10.77.0.2", "10.77.0.1", "1280"}); err == nil {
		t.Fatal("чужое имя канала принято")
	}
	if _, err := parseTunArgs([]string{`\\.\pipe\newvpn-0123456789abcdef`, "10.77.0.2", "10.77.0.1", "100"}); err == nil {
		t.Fatal("слишком маленький MTU принят")
	}
}
