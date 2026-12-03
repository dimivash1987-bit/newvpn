package server

import (
	"context"
	"net"
	"strconv"
	"sync"
	"time"

	"newvpn/internal/guard"
	"newvpn/internal/tunnel"
)

type udpRelay struct {
	sess   *tunnel.Session
	mu     sync.Mutex
	flows  map[string]*net.UDPConn
	closed bool
}

func newUDPRelay(sess *tunnel.Session) *udpRelay {
	return &udpRelay{sess: sess, flows: map[string]*net.UDPConn{}}
}

func (r *udpRelay) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	for k, c := range r.flows {
		_ = c.Close()
		delete(r.flows, k)
	}
}

func (r *udpRelay) Handle(host string, port uint16, data []byte) {
	if port == 0 || len(data) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return
	}
	var ip net.IP
	for _, cand := range ips {
		if err := guard.Allowed(cand.IP.String()); err != nil {
			return
		}
		if ip == nil {
			ip = cand.IP
		}
	}
	if ip == nil {
		return
	}
	key := net.JoinHostPort(host, strconv.Itoa(int(port)))
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	c := r.flows[key]
	if c == nil {
		if len(r.flows) >= 128 {
			r.mu.Unlock()
			return
		}
		pc, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: ip, Port: int(port)})
		if err != nil {
			r.mu.Unlock()
			return
		}
		c = pc
		r.flows[key] = c
		go r.read(key, host, port, c)
	}
	r.mu.Unlock()
	_, _ = c.Write(data)
}

func (r *udpRelay) read(key, host string, port uint16, c *net.UDPConn) {
	buf := make([]byte, 16*1024)
	for {
		_ = c.SetReadDeadline(time.Now().Add(60 * time.Second))
		n, err := c.Read(buf)
		if err != nil {
			r.mu.Lock()
			if r.flows[key] == c {
				delete(r.flows, key)
			}
			closed := r.closed
			r.mu.Unlock()
			if !closed {
				_ = c.Close()
			}
			return
		}
		_ = r.sess.SendDatagram(host, port, buf[:n])
	}
}
