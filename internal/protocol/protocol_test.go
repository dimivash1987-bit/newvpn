package protocol

import (
	"bytes"
	"testing"
)

func TestHelloRoundTrip(t *testing.T) {
	key := Key("correct-horse-battery")
	var buf bytes.Buffer
	if err := WriteHello(&buf, key, ModeProxy); err != nil {
		t.Fatal(err)
	}
	head := make([]byte, 64)
	if _, err := buf.Read(head); err != nil {
		t.Fatal(err)
	}
	if !ValidHello(head, key) {
		t.Fatal("свой пароль не принят")
	}
	if ValidHello(head, Key("другой-пароль-совсем")) {
		t.Fatal("чужой пароль принят")
	}
	mode, err := ReadHelloTail(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if mode != ModeProxy {
		t.Fatalf("режим %d", mode)
	}
	if buf.Len() != 0 {
		t.Fatalf("хвост %d байт", buf.Len())
	}
}

func TestWelcome(t *testing.T) {
	var buf bytes.Buffer
	want := Offer{Tun: &TunOffer{Address: "10.77.0.2/32", Peer: "10.77.0.1", MTU: 1280}}
	if err := WriteWelcome(&buf, StatusOK, want); err != nil {
		t.Fatal(err)
	}
	status, got, err := ReadWelcome(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if status != StatusOK || got.Tun == nil || got.Tun.Address != want.Tun.Address || got.Tun.Peer != want.Tun.Peer || got.Tun.MTU != want.Tun.MTU {
		t.Fatalf("%d %#v", status, got.Tun)
	}
}

func TestFrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	want := Frame{Type: FrameData, Flags: FlagFIN, StreamID: 7, Payload: []byte("привет")}
	if err := WriteFrame(&buf, want); err != nil {
		t.Fatal(err)
	}
	got, err := ReadFrame(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if got.Type != want.Type || got.Flags != want.Flags || got.StreamID != want.StreamID || string(got.Payload) != "привет" {
		t.Fatalf("%#v", got)
	}
}

func TestFrameTooLarge(t *testing.T) {
	var hdr [8]byte
	hdr[6] = 0xff
	hdr[7] = 0xff
	_, err := ReadFrame(bytes.NewReader(append(hdr[:], make([]byte, 4)...)))
	if err == nil {
		t.Fatal("ожидалась ошибка")
	}
}

func TestAddr(t *testing.T) {
	cases := []struct {
		host string
		port uint16
	}{
		{"1.2.3.4", 443},
		{"2001:db8::1", 53},
		{"vpn.example.com", 8443},
	}
	for _, tc := range cases {
		b, err := EncodeAddr(tc.host, tc.port)
		if err != nil {
			t.Fatal(err)
		}
		host, port, n, err := DecodeAddr(b)
		if err != nil {
			t.Fatal(err)
		}
		if host != tc.host || port != tc.port || n != len(b) {
			t.Fatalf("got %s:%d n=%d", host, port, n)
		}
	}
}
