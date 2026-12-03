// Локальный HTTP-прокси. Поддерживает CONNECT и обычные HTTP-запросы.
package httpproxy

import (
	"bufio"
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"time"
)

// DialFunc открывает TCP через туннель.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Serve принимает клиентов, пока ctx не отменён.
func Serve(ctx context.Context, addr string, dial DialFunc) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	defer ln.Close()
	log.Printf("HTTP-прокси слушает %s", ln.Addr())
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			continue
		}
		go handle(c, dial)
	}
}

func handle(conn net.Conn, dial DialFunc) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReader(conn)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	if req.Method == http.MethodConnect {
		connect(conn, br, req, dial)
		return
	}
	forward(conn, req, dial)
}

func connect(conn net.Conn, br *bufio.Reader, req *http.Request, dial DialFunc) {
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	if !strings.Contains(host, ":") {
		host = net.JoinHostPort(host, "443")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	remote, err := dial(ctx, "tcp", host)
	cancel()
	if err != nil {
		_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
		return
	}
	defer remote.Close()
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	left := &prefixConn{Conn: conn, r: br}
	relay(left, remote)
}

func forward(conn net.Conn, req *http.Request, dial DialFunc) {
	host := req.URL.Host
	if host == "" {
		host = req.Host
	}
	if host == "" {
		_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
		return
	}
	if !strings.Contains(host, ":") {
		host = net.JoinHostPort(host, "80")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	remote, err := dial(ctx, "tcp", host)
	cancel()
	if err != nil {
		_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
		return
	}
	defer remote.Close()
	req.RequestURI = ""
	if req.URL.Scheme == "" {
		req.URL.Scheme = "http"
	}
	if err := req.Write(remote); err != nil {
		return
	}
	resp, err := http.ReadResponse(bufio.NewReader(remote), req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	_ = resp.Write(conn)
}

func relay(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(a, b)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(b, a)
		done <- struct{}{}
	}()
	<-done
	_ = a.Close()
	_ = b.Close()
	<-done
}

type prefixConn struct {
	net.Conn
	r io.Reader
}

func (p *prefixConn) Read(b []byte) (int, error) { return p.r.Read(b) }
