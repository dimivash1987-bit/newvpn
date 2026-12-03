package tunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"newvpn/internal/protocol"
)

const (
	streamBuffer = 256 * 1024
	maxStreams   = 512
	idleTimeout  = 90 * time.Second
	writeTimeout = 60 * time.Second
	pingEvery    = 20 * time.Second
	maxDatagram  = 16 * 1024
)

// OpenFunc устанавливает исходящее TCP-соединение для нового потока.
type OpenFunc func(host string, port uint16) (net.Conn, error)

type openCoder interface {
	OpenCode() byte
}

// Session — одно TLS-соединение с несколькими потоками и пакетами TUN.
type Session struct {
	conn net.Conn
	wmu  sync.Mutex

	mu      sync.Mutex
	streams map[uint32]*Stream
	pending map[uint32]chan byte
	nextID  uint32
	closed  bool
	dead    chan struct{}
	once    sync.Once

	OnOpen     OpenFunc
	OnPacket   func([]byte)
	OnDatagram func(host string, port uint16, data []byte)
	OnClose    func()
}

// Stream — один TCP-поток внутри сессии. Удовлетворяет net.Conn.
type Stream struct {
	id     uint32
	s      *Session
	buf    *byteBuf
	remote string

	writeClosed atomic.Bool
	localDone   atomic.Bool
}

func New(conn net.Conn) *Session {
	return &Session{
		conn:    conn,
		streams: make(map[uint32]*Stream),
		pending: make(map[uint32]chan byte),
		dead:    make(chan struct{}),
	}
}

func (s *Session) Start() {
	go s.readLoop()
	go s.pingLoop()
}

func (s *Session) Done() <-chan struct{} { return s.dead }

func (s *Session) Closed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (s *Session) Close() {
	s.closeAll(nil)
}

func (s *Session) closeAll(err error) {
	s.once.Do(func() {
		s.mu.Lock()
		s.closed = true
		streams := s.streams
		pending := s.pending
		s.streams = map[uint32]*Stream{}
		s.pending = map[uint32]chan byte{}
		onClose := s.OnClose
		s.mu.Unlock()
		close(s.dead)
		for _, st := range streams {
			st.buf.closeWith(err)
		}
		for _, ch := range pending {
			select {
			case ch <- protocol.OpenErrGeneral:
			default:
			}
		}
		_ = s.conn.Close()
		if onClose != nil {
			onClose()
		}
	})
}

func (s *Session) Open(ctx context.Context, host string, port uint16) (*Stream, error) {
	payload, err := protocol.EncodeAddr(host, port)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, errors.New("сессия закрыта")
	}
	if len(s.streams) >= maxStreams {
		s.mu.Unlock()
		return nil, errors.New("слишком много потоков")
	}
	s.nextID++
	id := s.nextID
	st := newStream(id, s, net.JoinHostPort(host, itoaPort(port)))
	ch := make(chan byte, 1)
	s.streams[id] = st
	s.pending[id] = ch
	s.mu.Unlock()

	if err := s.writeFrame(protocol.Frame{Type: protocol.FrameOpen, StreamID: id, Payload: payload}); err != nil {
		s.drop(id)
		return nil, err
	}
	select {
	case code := <-ch:
		if code != protocol.OpenOK {
			s.drop(id)
			return nil, protocol.OpenError(code)
		}
		return st, nil
	case <-ctx.Done():
		_ = s.writeFrame(protocol.Frame{Type: protocol.FrameClose, StreamID: id})
		s.drop(id)
		return nil, ctx.Err()
	case <-s.dead:
		return nil, errors.New("сессия закрыта")
	}
}

func (s *Session) SendPacket(pkt []byte) error {
	if len(pkt) == 0 || len(pkt) > protocol.MaxPayload {
		return errors.New("некорректный пакет")
	}
	return s.writeFrame(protocol.Frame{Type: protocol.FramePacket, Payload: pkt})
}

func (s *Session) SendDatagram(host string, port uint16, data []byte) error {
	if len(data) > maxDatagram {
		return errors.New("датаграмма слишком большая")
	}
	addr, err := protocol.EncodeAddr(host, port)
	if err != nil {
		return err
	}
	payload := make([]byte, len(addr)+len(data))
	copy(payload, addr)
	copy(payload[len(addr):], data)
	return s.writeFrame(protocol.Frame{Type: protocol.FrameDatagram, Payload: payload})
}

func (s *Session) writeFrame(f protocol.Frame) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	_ = s.conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	return protocol.WriteFrame(s.conn, f)
}

func (s *Session) pingLoop() {
	t := time.NewTicker(pingEvery)
	defer t.Stop()
	var n uint64
	for {
		select {
		case <-s.dead:
			return
		case <-t.C:
			n++
			var p [8]byte
			p[0] = byte(n)
			if err := s.writeFrame(protocol.Frame{Type: protocol.FramePing, Payload: p[:]}); err != nil {
				s.closeAll(err)
				return
			}
		}
	}
}

func (s *Session) readLoop() {
	defer s.closeAll(io.ErrClosedPipe)
	for {
		_ = s.conn.SetReadDeadline(time.Now().Add(idleTimeout))
		f, err := protocol.ReadFrame(s.conn)
		if err != nil {
			return
		}
		switch f.Type {
		case protocol.FrameData:
			st := s.get(f.StreamID)
			if st == nil {
				continue
			}
			if len(f.Payload) > 0 && !st.buf.put(f.Payload) {
				st.buf.closeWith(errors.New("поток сброшен"))
				s.drop(f.StreamID)
				_ = s.writeFrame(protocol.Frame{Type: protocol.FrameClose, StreamID: f.StreamID})
				continue
			}
			if f.Flags&protocol.FlagFIN != 0 {
				st.buf.closeWith(nil)
				s.dropIfDone(st)
			}
		case protocol.FrameOpen:
			s.acceptOpen(f)
		case protocol.FrameOpenOK:
			s.resolve(f.StreamID, protocol.OpenOK)
		case protocol.FrameOpenErr:
			code := byte(protocol.OpenErrGeneral)
			if len(f.Payload) > 0 {
				code = f.Payload[0]
			}
			s.resolve(f.StreamID, code)
		case protocol.FrameClose:
			st := s.get(f.StreamID)
			if st == nil {
				continue
			}
			st.buf.closeWith(nil)
			s.dropIfDone(st)
		case protocol.FramePing:
			_ = s.writeFrame(protocol.Frame{Type: protocol.FramePong, Payload: append([]byte(nil), f.Payload...)})
		case protocol.FramePong:
		case protocol.FramePacket:
			if s.OnPacket != nil && len(f.Payload) > 0 {
				pkt := append([]byte(nil), f.Payload...)
				s.OnPacket(pkt)
			}
		case protocol.FrameDatagram:
			if s.OnDatagram == nil {
				continue
			}
			host, port, n, err := protocol.DecodeAddr(f.Payload)
			if err != nil || n > len(f.Payload) {
				continue
			}
			data := append([]byte(nil), f.Payload[n:]...)
			go s.OnDatagram(host, port, data)
		}
	}
}

func (s *Session) acceptOpen(f protocol.Frame) {
	host, port, _, err := protocol.DecodeAddr(f.Payload)
	if err != nil || s.OnOpen == nil {
		_ = s.writeFrame(protocol.Frame{Type: protocol.FrameOpenErr, StreamID: f.StreamID, Payload: []byte{protocol.OpenErrGeneral}})
		return
	}
	s.mu.Lock()
	if s.closed || len(s.streams) >= maxStreams {
		s.mu.Unlock()
		_ = s.writeFrame(protocol.Frame{Type: protocol.FrameOpenErr, StreamID: f.StreamID, Payload: []byte{protocol.OpenErrDenied}})
		return
	}
	if _, exists := s.streams[f.StreamID]; exists {
		s.mu.Unlock()
		return
	}
	st := newStream(f.StreamID, s, net.JoinHostPort(host, itoaPort(port)))
	s.streams[f.StreamID] = st
	handler := s.OnOpen
	s.mu.Unlock()

	go func() {
		remote, err := handler(host, port)
		if err != nil {
			code := byte(protocol.OpenErrGeneral)
			var ce openCoder
			if errors.As(err, &ce) {
				code = ce.OpenCode()
			}
			_ = s.writeFrame(protocol.Frame{Type: protocol.FrameOpenErr, StreamID: f.StreamID, Payload: []byte{code}})
			s.drop(f.StreamID)
			return
		}
		if err := s.writeFrame(protocol.Frame{Type: protocol.FrameOpenOK, StreamID: f.StreamID}); err != nil {
			_ = remote.Close()
			s.drop(f.StreamID)
			return
		}
		Relay(st, remote)
		s.drop(f.StreamID)
	}()
}

func (s *Session) resolve(id uint32, code byte) {
	s.mu.Lock()
	ch := s.pending[id]
	delete(s.pending, id)
	s.mu.Unlock()
	if ch == nil {
		return
	}
	select {
	case ch <- code:
	default:
	}
}

func (s *Session) get(id uint32) *Stream {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.streams[id]
}

func (s *Session) drop(id uint32) {
	s.mu.Lock()
	st := s.streams[id]
	delete(s.streams, id)
	delete(s.pending, id)
	s.mu.Unlock()
	if st != nil {
		st.buf.closeWith(nil)
	}
}

func (s *Session) dropIfDone(st *Stream) {
	if st.writeClosed.Load() {
		s.drop(st.id)
	}
}

func newStream(id uint32, s *Session, remote string) *Stream {
	return &Stream{id: id, s: s, buf: newBuf(streamBuffer), remote: remote}
}

func (st *Stream) Read(p []byte) (int, error) { return st.buf.Read(p) }

func (st *Stream) Write(p []byte) (int, error) {
	if st.writeClosed.Load() {
		return 0, io.ErrClosedPipe
	}
	if len(p) == 0 {
		return 0, nil
	}
	// Кадры ограничены MaxPayload. Большой Write режется на части.
	written := 0
	for len(p) > 0 {
		n := len(p)
		if n > protocol.MaxPayload {
			n = protocol.MaxPayload
		}
		chunk := append([]byte(nil), p[:n]...)
		if err := st.s.writeFrame(protocol.Frame{Type: protocol.FrameData, StreamID: st.id, Payload: chunk}); err != nil {
			return written, err
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

func (st *Stream) CloseWrite() error {
	if !st.writeClosed.CompareAndSwap(false, true) {
		return nil
	}
	err := st.s.writeFrame(protocol.Frame{Type: protocol.FrameClose, Flags: protocol.FlagFIN, StreamID: st.id})
	st.s.dropIfDone(st)
	return err
}

func (st *Stream) Close() error {
	_ = st.CloseWrite()
	if st.localDone.CompareAndSwap(false, true) {
		st.buf.closeWith(nil)
		st.s.drop(st.id)
	}
	return nil
}

func (st *Stream) LocalAddr() net.Addr  { return streamAddr("newvpn") }
func (st *Stream) RemoteAddr() net.Addr { return streamAddr(st.remote) }

func (st *Stream) SetDeadline(t time.Time) error {
	return st.SetReadDeadline(t)
}

func (st *Stream) SetReadDeadline(t time.Time) error {
	st.buf.setDeadline(t)
	return nil
}

func (st *Stream) SetWriteDeadline(time.Time) error { return nil }

type streamAddr string

func (a streamAddr) Network() string { return "newvpn" }
func (a streamAddr) String() string  { return string(a) }

// Relay копирует байты в обе стороны и закрывает запись при EOF.
func Relay(a, b io.ReadWriteCloser) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(a, b)
		closeWrite(a)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(b, a)
		closeWrite(b)
	}()
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}

func closeWrite(c io.Closer) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

func itoaPort(p uint16) string {
	if p == 0 {
		return "0"
	}
	var buf [5]byte
	i := len(buf)
	for p > 0 {
		i--
		buf[i] = byte('0' + p%10)
		p /= 10
	}
	return string(buf[i:])
}
