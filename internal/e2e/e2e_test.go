package e2e

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"newvpn/internal/client"
	"newvpn/internal/config"
	"newvpn/internal/protocol"
	"newvpn/internal/server"
	"newvpn/internal/socks"
	"newvpn/internal/tlsutil"
)

func TestTunnelAndWebsite(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "fullchain.pem")
	keyPath := filepath.Join(dir, "privkey.pem")
	certPEM, keyPEM, err := tlsutil.Generate("vpn.test")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	pin := pinOf(t, certPEM)
	password := "correct-horse-battery"

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv, err := server.New(config.Server{
		Listen:   "127.0.0.1:0",
		Cert:     certPath,
		Key:      keyPath,
		Password: password,
	})
	if err != nil {
		t.Fatal(err)
	}
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Run(ctx) }()
	addr := srv.Addr()
	if addr == "" {
		t.Fatal(<-errCh)
	}

	dialer, err := client.New(config.Client{
		Server:      addr,
		SNI:         "vpn.test",
		Password:    password,
		Fingerprint: "safari",
		Pin:         pin,
		SOCKS:       "127.0.0.1:0",
	})
	if err != nil {
		t.Fatal(err)
	}

	_, err = dialer.DialContext(context.Background(), "tcp", "127.0.0.1:1")
	if err == nil {
		t.Fatal("петлевой адрес сервера не должен открываться")
	}

	if ip := outboundIP(); ip != "" {
		echo := serveEcho(t, net.JoinHostPort(ip, "0"))
		ctxDial, stop := context.WithTimeout(context.Background(), 10*time.Second)
		conn, err := dialer.DialContext(ctxDial, "tcp", echo)
		stop()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(conn, "abc"); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 3)
		if _, err := io.ReadFull(conn, buf); err != nil {
			t.Fatal(err)
		}
		if string(buf) != "abc" {
			t.Fatalf("эхо %q", buf)
		}
		_ = conn.Close()

		socksAddr := freeAddr(t)
		go func() {
			_ = socks.Serve(ctx, socksAddr, dialer.DialContext, dialer)
		}()
		waitListen(t, socksAddr)
		sc, err := socksDial(socksAddr, echo)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(sc, "xyz"); err != nil {
			t.Fatal(err)
		}
		buf = make([]byte, 3)
		if _, err := io.ReadFull(sc, buf); err != nil {
			t.Fatal(err)
		}
		if string(buf) != "xyz" {
			t.Fatalf("socks %q", buf)
		}
		_ = sc.Close()
	}

	body := httpsGet(t, addr, "vpn.test", "/")
	if !contains(body, "Короткие записи") {
		t.Fatalf("сайт: %s", body)
	}
	if contains(body, password) {
		t.Fatal("пароль попал в страницу")
	}

	raw := tls.Client(mustDial(t, addr), &tls.Config{InsecureSkipVerify: true, ServerName: "vpn.test"})
	if err := raw.Handshake(); err != nil {
		t.Fatal(err)
	}
	if err := protocol.WriteHello(raw, protocol.Key("другой-длинный-пароль"), protocol.ModeProxy); err != nil {
		t.Fatal(err)
	}
	_ = raw.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := bufio.NewReader(raw).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if len(line) < 8 || line[:8] != "HTTP/1.1" {
		t.Fatalf("вместо сайта: %q", line)
	}
	_ = raw.Close()
}

func pinOf(t *testing.T, certPEM []byte) string {
	t.Helper()
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("pem")
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return tlsutil.SPKIPin(c)
}

func httpsGet(t *testing.T, addr, name, path string) string {
	t.Helper()
	conn := tls.Client(mustDial(t, addr), &tls.Config{InsecureSkipVerify: true, ServerName: name})
	defer conn.Close()
	if err := conn.Handshake(); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(conn, "GET "+path+" HTTP/1.1\r\nHost: "+name+"\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func mustDial(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func serveEcho(t *testing.T, addr string) string {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func outboundIP() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok || ipnet.IP.To4() == nil || ipnet.IP.IsLoopback() {
				continue
			}
			return ipnet.IP.String()
		}
	}
	return ""
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func waitListen(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("не дождались %s", addr)
}

func socksDial(proxyAddr, dest string) (net.Conn, error) {
	c, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		c.Close()
		return nil, err
	}
	ack := make([]byte, 2)
	if _, err := io.ReadFull(c, ack); err != nil {
		c.Close()
		return nil, err
	}
	host, portStr, err := net.SplitHostPort(dest)
	if err != nil {
		c.Close()
		return nil, err
	}
	ip := net.ParseIP(host).To4()
	req := []byte{5, 1, 0, 1}
	req = append(req, ip...)
	var port uint16
	for _, ch := range portStr {
		port = port*10 + uint16(ch-'0')
	}
	req = append(req, byte(port>>8), byte(port))
	if _, err := c.Write(req); err != nil {
		c.Close()
		return nil, err
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(c, hdr); err != nil {
		c.Close()
		return nil, err
	}
	if hdr[1] != 0 {
		c.Close()
		return nil, io.ErrUnexpectedEOF
	}
	switch hdr[3] {
	case 1:
		_, err = io.CopyN(io.Discard, c, 6)
	case 4:
		_, err = io.CopyN(io.Discard, c, 18)
	default:
		err = io.ErrUnexpectedEOF
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func contains(s, part string) bool {
	return len(s) >= len(part) && (s == part || len(part) == 0 || (len(s) > 0 && indexOf(s, part) >= 0))
}

func indexOf(s, part string) int {
	for i := 0; i+len(part) <= len(s); i++ {
		if s[i:i+len(part)] == part {
			return i
		}
	}
	return -1
}
