//go:build darwin

package tun

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestAuthorizationAPIDoesNotPrompt(t *testing.T) {
	if err := authProbe(); err != nil {
		t.Fatal(err)
	}
}

func TestPassFileDescriptor(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if _, err := w.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}

	errCh := make(chan error, 1)
	go func() {
		conn, err := net.Dial("unix", path)
		if err != nil {
			errCh <- err
			return
		}
		defer conn.Close()
		errCh <- sendFD(conn.(*net.UnixConn), int(r.Fd()), "utun9")
	}()

	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	dev, err := recvDevice(conn.(*net.UnixConn))
	if err != nil {
		t.Fatal(err)
	}
	defer dev.Close()
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
	_ = r.Close()
	if dev.Name() != "utun9" {
		t.Fatalf("имя %s", dev.Name())
	}
	buf := make([]byte, 2)
	n, err := dev.f.Read(buf)
	if err != nil || string(buf[:n]) != "hi" {
		t.Fatalf("данные %q %v", buf[:n], err)
	}
}
