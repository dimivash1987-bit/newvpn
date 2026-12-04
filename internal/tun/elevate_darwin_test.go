//go:build darwin

package tun

import (
	"net"
	"strings"
	"testing"
)

func TestDelCmdStripsInterface(t *testing.T) {
	got := delCmd([]string{"route", "add", "-net", "0.0.0.0", "-netmask", "128.0.0.0", "-interface", "utun5"})
	want := "route delete -net 0.0.0.0 -netmask 128.0.0.0"
	if strings.Join(got, " ") != want {
		t.Fatalf("снятие маршрута: %q", strings.Join(got, " "))
	}
	host := delCmd([]string{"route", "add", "-host", "1.2.3.4", "10.0.0.1"})
	if strings.Join(host, " ") != "route delete -host 1.2.3.4 10.0.0.1" {
		t.Fatalf("маршрут до сервера: %q", strings.Join(host, " "))
	}
}

func TestHasInet(t *testing.T) {
	info := "\tinet 10.77.0.2 --> 10.77.0.1 netmask 0xffffffff\n"
	if !hasInet(info, "10.77.0.2") {
		t.Fatal("адрес интерфейса не найден")
	}
	if hasInet(info, "10.77.0.20") || hasInet("\tinet 10.77.0.20 --> 10.77.0.1\n", "10.77.0.2") {
		t.Fatal("чужой адрес принят")
	}
}

func TestAuthorizationAPIDoesNotPrompt(t *testing.T) {
	if err := authProbe(); err != nil {
		t.Fatal(err)
	}
}

func TestFramedDeviceCarriesPackets(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	dev := newFramedDevice("utun9", a, nil)
	pkt := []byte{0x45, 0x00, 0x00, 0x1c}
	errCh := make(chan error, 1)
	go func() {
		_, err := dev.WritePacket(pkt)
		errCh <- err
	}()
	got := make([]byte, 32)
	n, err := readPacketFrame(b, got)
	if err != nil {
		t.Fatal(err)
	}
	if string(got[:n]) != string(pkt) {
		t.Fatalf("записано %x", got[:n])
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	go func() {
		_, _ = writePacketFrame(b, []byte{0x45, 0x01})
	}()
	n, err = dev.ReadPacket(got)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 || got[1] != 0x01 {
		t.Fatalf("прочитано %x", got[:n])
	}
}
