package server

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"runtime"
	"sync"
	"time"

	"newvpn/internal/config"
	"newvpn/internal/guard"
	"newvpn/internal/protocol"
	"newvpn/internal/tlsutil"
	"newvpn/internal/tun"
	"newvpn/internal/tunnel"
)

// Server принимает HTTPS. С паролем это туннель, без пароля — обычный сайт.
type Server struct {
	cfg     config.Server
	key     []byte
	tlsConf *tls.Config
	siteDir string

	ready     chan struct{}
	readyOnce sync.Once
	addr      string
	addrMu    sync.Mutex

	tunDev     *tun.Device
	tunMu      sync.Mutex
	tunSess    *tunnel.Session
	natCleanup func()

	sessMu sync.Mutex
	sess   map[*tunnel.Session]struct{}
}

func New(cfg config.Server) (*Server, error) {
	tlsConf, err := tlsutil.ServerTLS(cfg.Cert, cfg.Key)
	if err != nil {
		return nil, err
	}
	s := &Server{
		cfg:     cfg,
		key:     protocol.Key(cfg.Password),
		tlsConf: tlsConf,
		siteDir: cfg.SiteDir,
		ready:   make(chan struct{}),
		sess:    map[*tunnel.Session]struct{}{},
	}
	if cfg.Tun != nil && cfg.Tun.Enabled {
		if runtime.GOOS != "linux" {
			return nil, errors.New("режим TUN сервера поддерживается на Linux")
		}
		dev, err := tun.Open(cfg.Tun.Name)
		if err != nil {
			return nil, err
		}
		if err := tun.ConfigureServer(dev.Name(), cfg.Tun.Address, cfg.Tun.MTU); err != nil {
			_ = dev.Close()
			return nil, err
		}
		s.tunDev = dev
		if cfg.Tun.NAT {
			cleanup, err := tun.EnableNAT(dev.Name(), cfg.Tun.Address)
			if err != nil {
				_ = dev.Close()
				return nil, err
			}
			s.natCleanup = cleanup
		}
		log.Printf("TUN %s %s", dev.Name(), cfg.Tun.Address)
	}
	return s, nil
}

// Addr ждёт, пока сервер начнёт слушать.
func (s *Server) Addr() string {
	<-s.ready
	s.addrMu.Lock()
	defer s.addrMu.Unlock()
	return s.addr
}

func (s *Server) markReady() { s.readyOnce.Do(func() { close(s.ready) }) }

// Run слушает cfg.Listen до отмены ctx.
func (s *Server) Run(ctx context.Context) error {
	defer s.markReady()
	ln, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		return err
	}
	s.addrMu.Lock()
	s.addr = ln.Addr().String()
	s.addrMu.Unlock()
	s.markReady()

	go func() {
		<-ctx.Done()
		_ = ln.Close()
		s.closeSessions()
		if s.tunDev != nil {
			_ = s.tunDev.Close()
		}
		if s.natCleanup != nil {
			s.natCleanup()
		}
	}()
	if s.tunDev != nil {
		go s.readTun()
	}
	log.Printf("слушаю %s", s.addr)
	sem := make(chan struct{}, 4096)
	for {
		raw, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			continue
		}
		select {
		case sem <- struct{}{}:
		default:
			_ = raw.Close()
			continue
		}
		go func() {
			defer func() { <-sem }()
			s.handle(raw)
		}()
	}
}

func (s *Server) handle(raw net.Conn) {
	defer raw.Close()
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}
	_ = raw.SetDeadline(time.Now().Add(15 * time.Second))
	tlsConn := tls.Server(raw, s.tlsConf)
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	_ = tlsConn.SetDeadline(time.Time{})
	_ = tlsConn.SetReadDeadline(time.Now().Add(8 * time.Second))

	head := make([]byte, 64)
	n, err := io.ReadFull(tlsConn, head)
	if err != nil {
		if n > 0 {
			log.Printf("веб %s", raw.RemoteAddr())
			s.fallback(tlsConn, head[:n])
		}
		return
	}
	if !protocol.ValidHello(head, s.key) {
		log.Printf("веб %s", raw.RemoteAddr())
		s.fallback(tlsConn, head)
		return
	}
	_ = tlsConn.SetReadDeadline(time.Now().Add(8 * time.Second))
	mode, err := protocol.ReadHelloTail(tlsConn)
	if err != nil {
		return
	}
	sess := tunnel.New(tlsConn)
	status := byte(protocol.StatusOK)
	if mode == protocol.ModeTUN {
		status = s.claimTun(sess)
	}
	if err := protocol.WriteWelcome(tlsConn, status, s.offer()); err != nil {
		return
	}
	_ = tlsConn.SetDeadline(time.Time{})

	relay := newUDPRelay(sess)
	sess.OnOpen = func(host string, port uint16) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		return guard.DialTCP(ctx, host, port)
	}
	sess.OnDatagram = relay.Handle
	sess.OnPacket = func(pkt []byte) {
		if s.tunDev == nil || s.currentTun() != sess {
			return
		}
		_, _ = s.tunDev.WritePacket(pkt)
	}
	sess.OnClose = func() {
		s.releaseTun(sess)
		relay.Close()
		s.untrack(sess)
	}
	s.track(sess)
	log.Printf("туннель %s", raw.RemoteAddr())
	sess.Start()
	<-sess.Done()
}

func (s *Server) offer() protocol.Offer {
	if s.cfg.Tun == nil || !s.cfg.Tun.Enabled || s.tunDev == nil {
		return protocol.Offer{}
	}
	address, peer, mtu, err := clientTunnel(s.cfg.Tun.Address, s.cfg.Tun.MTU)
	if err != nil {
		log.Printf("параметры TUN: %v", err)
		return protocol.Offer{}
	}
	return protocol.Offer{Tun: &protocol.TunOffer{Address: address, Peer: peer, MTU: mtu}}
}

func clientTunnel(serverCIDR string, mtu int) (address, peer string, mtuOut int, err error) {
	ip, network, err := net.ParseCIDR(serverCIDR)
	if err != nil {
		return "", "", 0, err
	}
	v4 := ip.To4()
	if v4 == nil {
		return "", "", 0, errors.New("TUN сервера должен быть IPv4")
	}
	next := make(net.IP, len(v4))
	copy(next, v4)
	next[3]++
	if !network.Contains(next) {
		return "", "", 0, errors.New("в сети TUN нет адреса для клиента")
	}
	if mtu <= 0 {
		mtu = 1280
	}
	return next.String() + "/32", v4.String(), mtu, nil
}

func (s *Server) claimTun(sess *tunnel.Session) byte {
	if s.tunDev == nil {
		return protocol.StatusTunUnavailable
	}
	s.tunMu.Lock()
	old := s.tunSess
	s.tunSess = sess
	s.tunMu.Unlock()
	if old != nil && old != sess && !old.Closed() {
		old.Close()
	}
	return protocol.StatusOK
}

func (s *Server) releaseTun(sess *tunnel.Session) {
	s.tunMu.Lock()
	if s.tunSess == sess {
		s.tunSess = nil
	}
	s.tunMu.Unlock()
}

func (s *Server) currentTun() *tunnel.Session {
	s.tunMu.Lock()
	defer s.tunMu.Unlock()
	return s.tunSess
}

func (s *Server) readTun() {
	buf := make([]byte, 2048)
	for {
		n, err := s.tunDev.ReadPacket(buf)
		if n > 0 {
			sess := s.currentTun()
			if sess != nil && !sess.Closed() {
				pkt := append([]byte(nil), buf[:n]...)
				_ = sess.SendPacket(pkt)
			}
		}
		if err != nil {
			return
		}
	}
}

func (s *Server) track(sess *tunnel.Session) {
	s.sessMu.Lock()
	s.sess[sess] = struct{}{}
	s.sessMu.Unlock()
}

func (s *Server) untrack(sess *tunnel.Session) {
	s.sessMu.Lock()
	delete(s.sess, sess)
	s.sessMu.Unlock()
}

func (s *Server) closeSessions() {
	s.sessMu.Lock()
	all := make([]*tunnel.Session, 0, len(s.sess))
	for sess := range s.sess {
		all = append(all, sess)
	}
	s.sessMu.Unlock()
	for _, sess := range all {
		sess.Close()
	}
}
