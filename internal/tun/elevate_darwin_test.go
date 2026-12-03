//go:build darwin

package tun

import (
	"net"
	"testing"
)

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
