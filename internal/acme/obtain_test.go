package acme

import "testing"

func TestObtainRejectsBadDomain(t *testing.T) {
	_, _, err := Obtain(nil, Options{Domain: "127.0.0.1", Email: "a@b.c", Dir: t.TempDir()})
	if err == nil {
		t.Fatal("адрес IP не должен приниматься как домен")
	}
	_, _, err = Obtain(nil, Options{Domain: "vpn.example.com", Email: "не почта", Dir: t.TempDir()})
	if err == nil {
		t.Fatal("почта должна проверяться до обращения к Let's Encrypt")
	}
}
