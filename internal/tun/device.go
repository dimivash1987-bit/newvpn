package tun

import (
	"encoding/binary"
	"io"
	"os"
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
}

func (d *Device) Name() string { return d.name }

func (d *Device) Close() error {
	if d == nil || d.f == nil {
		return nil
	}
	return d.f.Close()
}

func (d *Device) ReadPacket(buf []byte) (int, error) {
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
