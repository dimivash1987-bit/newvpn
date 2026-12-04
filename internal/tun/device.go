package tun

import (
	"bufio"
	"encoding/binary"
	"io"
	"os"
	"sync"
)

// Семейства адресов utun на Darwin. На Linux префикса нет.
const (
	darwinAFINET  = 2
	darwinAFINET6 = 30
)

// Device — TUN-интерфейс. На macOS перед пакетом четыре байта семейства адреса,
// на Linux при IFF_NO_PI пакет начинается сразу с IP-заголовка.
type Device struct {
	f    *os.File
	name string
	hdr  bool

	// framed — пакеты идут по обычному соединению с префиксом длины.
	// Так приложение читает TUN, который держит процесс администратора.
	framed bool
	rc     io.Closer
	r      *bufio.Reader
	w      io.Writer
	wmu    sync.Mutex
}

func newFramedDevice(name string, rw io.ReadWriteCloser, r *bufio.Reader) *Device {
	if r == nil {
		r = bufio.NewReader(rw)
	}
	return &Device{name: name, framed: true, rc: rw, r: r, w: rw}
}

func (d *Device) Name() string { return d.name }

// Raw сообщает, что дескриптор интерфейса принадлежит этому процессу.
func (d *Device) Raw() bool {
	return d != nil && !d.framed && d.f != nil
}

func (d *Device) Close() error {
	if d == nil {
		return nil
	}
	if d.framed {
		if d.rc == nil {
			return nil
		}
		return d.rc.Close()
	}
	if d.f == nil {
		return nil
	}
	return d.f.Close()
}

func (d *Device) ReadPacket(buf []byte) (int, error) {
	if d.framed {
		return readPacketFrame(d.r, buf)
	}
	if !d.hdr {
		return d.f.Read(buf)
	}
	tmp := make([]byte, len(buf)+4)
	n, err := d.f.Read(tmp)
	if n < 4 {
		if err != nil {
			return 0, err
		}
		return 0, io.ErrUnexpectedEOF
	}
	n -= 4
	if n > len(buf) {
		n = len(buf)
	}
	copy(buf, tmp[4:4+n])
	return n, err
}

func (d *Device) WritePacket(pkt []byte) (int, error) {
	if d.framed {
		d.wmu.Lock()
		defer d.wmu.Unlock()
		return writePacketFrame(d.w, pkt)
	}
	if !d.hdr {
		return d.f.Write(pkt)
	}
	frame := make([]byte, 4+len(pkt))
	fam := uint32(darwinAFINET)
	if len(pkt) > 0 && pkt[0]>>4 == 6 {
		fam = uint32(darwinAFINET6)
	}
	binary.BigEndian.PutUint32(frame[:4], fam)
	copy(frame[4:], pkt)
	if _, err := d.f.Write(frame); err != nil {
		return 0, err
	}
	return len(pkt), nil
}

func readPacketFrame(r io.Reader, buf []byte) (int, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n == 0 || n > len(buf) {
		return 0, io.ErrShortBuffer
	}
	_, err := io.ReadFull(r, buf[:n])
	return n, err
}

func writePacketFrame(w io.Writer, pkt []byte) (int, error) {
	if len(pkt) == 0 || len(pkt) > 65535 {
		return 0, io.ErrShortBuffer
	}
	frame := make([]byte, 2+len(pkt))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(pkt)))
	copy(frame[2:], pkt)
	n := 0
	for n < len(frame) {
		wrote, err := w.Write(frame[n:])
		n += wrote
		if err != nil {
			return 0, err
		}
	}
	return len(pkt), nil
}
