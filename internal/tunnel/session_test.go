package tunnel

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestSessionEcho(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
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

	ca, sa := net.Pipe()
	client := New(ca)
	server := New(sa)
	server.OnOpen = func(host string, port uint16) (net.Conn, error) {
		return net.Dial("tcp", ln.Addr().String())
	}
	client.Start()
	server.Start()
	defer client.Close()
	defer server.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := client.Open(ctx, "127.0.0.1", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(st, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ping" {
		t.Fatalf("got %q", buf)
	}
}

func TestTwoStreams(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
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

	ca, sa := net.Pipe()
	client := New(ca)
	server := New(sa)
	server.OnOpen = func(string, uint16) (net.Conn, error) {
		return net.Dial("tcp", ln.Addr().String())
	}
	client.Start()
	server.Start()
	defer client.Close()
	defer server.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	errCh := make(chan error, 2)
	for _, msg := range []string{"aaaa", "bbbb"} {
		msg := msg
		go func() {
			st, err := client.Open(ctx, "127.0.0.1", 9)
			if err != nil {
				errCh <- err
				return
			}
			defer st.Close()
			if _, err := io.WriteString(st, msg); err != nil {
				errCh <- err
				return
			}
			buf := make([]byte, len(msg))
			_, err = io.ReadFull(st, buf)
			if err != nil {
				errCh <- err
				return
			}
			if string(buf) != msg {
				errCh <- io.ErrUnexpectedEOF
				return
			}
			errCh <- nil
		}()
	}
	for i := 0; i < 2; i++ {
		if err := <-errCh; err != nil {
			t.Fatal(err)
		}
	}
}
