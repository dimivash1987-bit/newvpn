// Локальный SOCKS5. По умолчанию слушает только 127.0.0.1.
package socks

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"strconv"
	"sync"

	"newvpn/internal/protocol"
	"newvpn/internal/tunnel"
)

// DialFunc открывает TCP через туннель.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// UDPSink принимает ответную датаграмму.
type UDPSink interface {
	Deliver(host string, port uint16, data []byte)
}

// UDPBridge отправляет UDP через туннель.
type UDPBridge interface {
	SendUDP(ctx context.Context, host string, port uint16, data []byte) error
	AddUDPSink(UDPSink)
	RemoveUDPSink(UDPSink)
}

// Serve принимает SOCKS5-клиентов, пока ctx не отменён.
func Serve(ctx context.Context, addr string, dial DialFunc, udp UDPBridge) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	defer ln.Close()
	warnBind(addr)
	log.Printf("SOCKS5 слушает %s", ln.Addr())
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
		go handle(ctx, c, dial, udp)
	}
}

func handle(ctx context.Context, conn net.Conn, dial DialFunc, udp UDPBridge) {
	defer conn.Close()
	br := &readerConn{Conn: conn, r: newBufReader(conn)}
	if err := greeting(br); err != nil {
		return
	}
	cmd, host, port, err := request(br)
	if err != nil {
		_ = reply(conn, 1, "0.0.0.0", 0)
		return
	}
	switch cmd {
	case 1:
		remote, err := dial(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
		if err != nil {
			_ = reply(conn, repCode(err), "0.0.0.0", 0)
			return
		}
		defer remote.Close()
		if err := reply(conn, 0, "0.0.0.0", 0); err != nil {
			return
		}
		tunnel.Relay(br, remote)
	case 3:
		if udp == nil {
			_ = reply(conn, 7, "0.0.0.0", 0)
			return
		}
		if err := serveUDP(ctx, conn, udp); err != nil {
			_ = reply(conn, 1, "0.0.0.0", 0)
		}
	default:
		_ = reply(conn, 7, "0.0.0.0", 0)
	}
}

func greeting(r io.ReadWriter) error {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	if hdr[0] != 5 {
		return errors.New("только SOCKS5")
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(r, methods); err != nil {
		return err
	}
	_, err := r.Write([]byte{5, 0})
	return err
}

func request(r io.Reader) (cmd byte, host string, port uint16, err error) {
	var hdr [4]byte
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
		return 0, "", 0, err
	}
	if hdr[0] != 5 {
		return 0, "", 0, errors.New("только SOCKS5")
	}
	host, port, err = readAddr(r, hdr[3])
	return hdr[1], host, port, err
}

func readAddr(r io.Reader, atyp byte) (string, uint16, error) {
	switch atyp {
	case 1:
		buf := make([]byte, 6)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", 0, err
		}
		return net.IP(buf[:4]).String(), binary.BigEndian.Uint16(buf[4:]), nil
	case 4:
		buf := make([]byte, 18)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", 0, err
		}
		return net.IP(buf[:16]).String(), binary.BigEndian.Uint16(buf[16:]), nil
	case 3:
		var ln [1]byte
		if _, err := io.ReadFull(r, ln[:]); err != nil {
			return "", 0, err
		}
		buf := make([]byte, int(ln[0])+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", 0, err
		}
		return string(buf[:ln[0]]), binary.BigEndian.Uint16(buf[ln[0]:]), nil
	default:
		return "", 0, errors.New("неизвестный адрес")
	}
}

func reply(conn net.Conn, rep byte, host string, port uint16) error {
	addr, err := protocol.EncodeAddr(host, port)
	if err != nil {
		return err
	}
	out := make([]byte, 3+len(addr))
	out[0] = 5
	out[1] = rep
	copy(out[3:], addr)
	_, err = conn.Write(out)
	return err
}

func repCode(err error) byte {
	var ce interface{ OpenCode() byte }
	if errors.As(err, &ce) {
		switch ce.OpenCode() {
		case protocol.OpenErrDenied:
			return 2
		case protocol.OpenErrUnreachable:
			return 4
		case protocol.OpenErrRefused:
			return 5
		default:
			return 1
		}
	}
	return 1
}

type assoc struct {
	pc    net.PacketConn
	mu    sync.Mutex
	flows map[string]net.Addr
}

func (a *assoc) Deliver(host string, port uint16, data []byte) {
	key := net.JoinHostPort(host, strconv.Itoa(int(port)))
	a.mu.Lock()
	dest := a.flows[key]
	a.mu.Unlock()
	if dest == nil {
		return
	}
	addr, err := protocol.EncodeAddr(host, port)
	if err != nil {
		return
	}
	pkt := make([]byte, 3+len(addr)+len(data))
	copy(pkt[3:], addr)
	copy(pkt[3+len(addr):], data)
	_, _ = a.pc.WriteTo(pkt, dest)
}

func serveUDP(ctx context.Context, tcp net.Conn, bridge UDPBridge) error {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer pc.Close()
	local := pc.LocalAddr().(*net.UDPAddr)
	if err := reply(tcp, 0, "127.0.0.1", uint16(local.Port)); err != nil {
		return err
	}
	a := &assoc{pc: pc, flows: map[string]net.Addr{}}
	bridge.AddUDPSink(a)
	defer bridge.RemoveUDPSink(a)

	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, tcp)
		close(done)
		_ = pc.Close()
	}()

	buf := make([]byte, 64*1024)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return nil
		}
		if n < 4 || buf[2] != 0 {
			continue
		}
		host, port, consumed, err := protocol.DecodeAddr(buf[3:n])
		if err != nil {
			continue
		}
		data := append([]byte(nil), buf[3+consumed:n]...)
		key := net.JoinHostPort(host, strconv.Itoa(int(port)))
		a.mu.Lock()
		a.flows[key] = from
		a.mu.Unlock()
		if err := bridge.SendUDP(ctx, host, port, data); err != nil {
			log.Printf("udp: %v", err)
		}
		select {
		case <-done:
			return nil
		default:
		}
	}
}

func warnBind(addr string) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return
	}
	ip := net.ParseIP(host)
	if ip != nil && !ip.IsLoopback() {
		log.Printf("прокси %s доступен не только с этого компьютера", addr)
	}
}

// readerConn читает из буфера, который уже мог забрать байты из conn.
type readerConn struct {
	net.Conn
	r io.Reader
}

func (c *readerConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func newBufReader(c net.Conn) io.Reader { return &sticky{c: c} }

// sticky — тонкая обёртка: SOCKS читает заголовок сам, остаток тела
// не буферизуется сверх Read, поэтому отдельный bufio не обязателен.
type sticky struct{ c net.Conn }

func (s *sticky) Read(p []byte) (int, error) { return s.c.Read(p) }
