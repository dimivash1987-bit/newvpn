package client

import (
	"context"
	"errors"
	"log"
	"net"
	"strconv"
	"sync"

	"newvpn/internal/config"
	"newvpn/internal/protocol"
	"newvpn/internal/socks"
	"newvpn/internal/tlsutil"
	"newvpn/internal/tunnel"
)

// Dialer держит одно TLS-соединение с сервером и открывает в нём потоки.
type Dialer struct {
	cfg config.Client
	key []byte

	mu       sync.Mutex
	sess     *tunnel.Session
	flight   *flight
	tunOK    bool
	sinks    map[socks.UDPSink]struct{}
	onPacket func([]byte)
	onStatus StatusFunc
}

type flight struct {
	done chan struct{}
	sess *tunnel.Session
	err  error
}

func New(cfg config.Client) (*Dialer, error) {
	if cfg.Insecure {
		log.Printf("проверка сертификата отключена — так можно только для локальной проверки")
	}
	return &Dialer{
		cfg:   cfg,
		key:   protocol.Key(cfg.Password),
		sinks: map[socks.UDPSink]struct{}{},
	}, nil
}

// StatusFunc получает итог установки сессии и её обрыв.
type StatusFunc func(connected bool, message string)

// SetStatusFunc задаёт получателя состояния соединения.
func (d *Dialer) SetStatusFunc(fn StatusFunc) {
	d.mu.Lock()
	d.onStatus = fn
	d.mu.Unlock()
}

func (d *Dialer) emit(connected bool, message string) {
	d.mu.Lock()
	fn := d.onStatus
	d.mu.Unlock()
	if fn != nil {
		fn(connected, message)
	}
}

// TunOK сообщает, выдал ли сервер пакетный режим на текущей сессии.
func (d *Dialer) TunOK() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.tunOK
}

// SetPacketHandler принимает IP-пакеты из туннеля.
func (d *Dialer) SetPacketHandler(fn func([]byte)) {
	d.mu.Lock()
	d.onPacket = fn
	d.mu.Unlock()
}

// Tunnel возвращает адрес, который сервер выдал для этого подключения.
func (d *Dialer) Tunnel() (address, peer string, mtu int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cfg.Tun == nil {
		return "", "", 0
	}
	return d.cfg.Tun.Address, d.cfg.Tun.Peer, d.cfg.Tun.MTU
}

// Close обрывает текущую сессию. Повторный вызов ничего не делает.
func (d *Dialer) Close() {
	d.mu.Lock()
	s := d.sess
	d.sess = nil
	d.tunOK = false
	d.mu.Unlock()
	if s != nil {
		s.Close()
	}
}

// Session возвращает живую сессию, при необходимости устанавливая новую.
func (d *Dialer) Session(ctx context.Context) (*tunnel.Session, error) {
	d.mu.Lock()
	if d.sess != nil && !d.sess.Closed() {
		s := d.sess
		d.mu.Unlock()
		return s, nil
	}
	if d.flight != nil {
		f := d.flight
		d.mu.Unlock()
		select {
		case <-f.done:
			if f.err != nil {
				return nil, f.err
			}
			return f.sess, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	f := &flight{done: make(chan struct{})}
	d.flight = f
	d.mu.Unlock()

	sess, tunOK, err := d.handshake(ctx)
	d.mu.Lock()
	if err == nil {
		d.sess = sess
		d.tunOK = tunOK
		go func() {
			<-sess.Done()
			d.mu.Lock()
			current := d.sess == sess
			if current {
				d.sess = nil
				d.tunOK = false
			}
			d.mu.Unlock()
			if current {
				d.emit(false, "Соединение прервано")
			}
		}()
	}
	f.sess = sess
	f.err = err
	if d.flight == f {
		d.flight = nil
	}
	close(f.done)
	d.mu.Unlock()
	return sess, err
}

func (d *Dialer) handshake(ctx context.Context) (*tunnel.Session, bool, error) {
	conn, err := tlsutil.Dial(ctx, tlsutil.Client{
		Server:      d.cfg.Server,
		SNI:         d.cfg.SNI,
		Fingerprint: d.cfg.Fingerprint,
		Pin:         d.cfg.Pin,
		CAFile:      d.cfg.CAFile,
		Insecure:    d.cfg.Insecure,
	})
	if err != nil {
		return nil, false, err
	}
	mode := protocol.ModeProxy
	if d.cfg.Tun != nil && d.cfg.Tun.Enabled {
		mode = protocol.ModeTUN
	}
	if err := protocol.WriteHello(conn, d.key, mode); err != nil {
		_ = conn.Close()
		return nil, false, err
	}
	status, offer, err := protocol.ReadWelcome(conn)
	if err != nil {
		_ = conn.Close()
		return nil, false, err
	}
	if mode == protocol.ModeTUN && status == protocol.StatusOK {
		if offer.Tun == nil || offer.Tun.Address == "" || offer.Tun.Peer == "" {
			_ = conn.Close()
			return nil, false, errors.New("сервер не передал параметры туннеля")
		}
		if d.cfg.Tun == nil {
			d.cfg.Tun = &config.ClientTun{Enabled: true}
		}
		d.cfg.Tun.Address = offer.Tun.Address
		d.cfg.Tun.Peer = offer.Tun.Peer
		d.cfg.Tun.MTU = offer.Tun.MTU
		if d.cfg.Tun.MTU <= 0 {
			d.cfg.Tun.MTU = 1280
		}
	}
	tunOK := false
	switch status {
	case protocol.StatusOK:
		tunOK = mode == protocol.ModeTUN
	case protocol.StatusTunBusy:
		if mode == protocol.ModeTUN {
			_ = conn.Close()
			return nil, false, errors.New("сервер ещё держит предыдущий туннель")
		}
		log.Printf("сервер уже отдал TUN другому клиенту, работает только прокси")
	case protocol.StatusTunUnavailable:
		if mode == protocol.ModeTUN {
			_ = conn.Close()
			return nil, false, errors.New("на сервере не включён пакетный режим")
		}
		log.Printf("на сервере не включён TUN, работает только прокси")
	default:
		_ = conn.Close()
		return nil, false, errors.New("сервер отклонил сессию")
	}
	sess := tunnel.New(conn)
	sess.OnDatagram = d.deliver
	sess.OnPacket = d.dispatchPacket
	sess.Start()
	log.Printf("соединение с %s установлено", d.cfg.Server)
	d.emit(true, "Подключено к "+d.cfg.Server)
	return sess, tunOK, nil
}

// DialContext открывает TCP через туннель.
func (d *Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, errors.New("поддерживается только TCP")
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return nil, err
	}
	var last error
	for attempt := 0; attempt < 2; attempt++ {
		sess, err := d.Session(ctx)
		if err != nil {
			return nil, err
		}
		st, err := sess.Open(ctx, host, uint16(port))
		if err == nil {
			return st, nil
		}
		last = err
		if !sess.Closed() {
			return nil, err
		}
	}
	return nil, last
}

func (d *Dialer) SendUDP(ctx context.Context, host string, port uint16, data []byte) error {
	sess, err := d.Session(ctx)
	if err != nil {
		return err
	}
	return sess.SendDatagram(host, port, data)
}

func (d *Dialer) AddUDPSink(s socks.UDPSink) {
	d.mu.Lock()
	d.sinks[s] = struct{}{}
	d.mu.Unlock()
}

func (d *Dialer) RemoveUDPSink(s socks.UDPSink) {
	d.mu.Lock()
	delete(d.sinks, s)
	d.mu.Unlock()
}

func (d *Dialer) deliver(host string, port uint16, data []byte) {
	d.mu.Lock()
	sinks := make([]socks.UDPSink, 0, len(d.sinks))
	for s := range d.sinks {
		sinks = append(sinks, s)
	}
	d.mu.Unlock()
	cp := append([]byte(nil), data...)
	for _, s := range sinks {
		s.Deliver(host, port, cp)
	}
}

func (d *Dialer) dispatchPacket(pkt []byte) {
	d.mu.Lock()
	fn := d.onPacket
	d.mu.Unlock()
	if fn != nil {
		fn(append([]byte(nil), pkt...))
	}
}

// SendPacket отправляет IP-пакет в TUN сервера.
func (d *Dialer) SendPacket(ctx context.Context, pkt []byte) error {
	sess, err := d.Session(ctx)
	if err != nil {
		return err
	}
	return sess.SendPacket(pkt)
}
