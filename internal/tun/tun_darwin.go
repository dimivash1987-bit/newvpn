//go:build darwin

package tun

import (
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const utunControl = "com.apple.net.utun_control"

func Open(name string) (*Device, error) {
	probe, err := unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, 2)
	if err != nil {
		return nil, err
	}
	var info unix.CtlInfo
	copy(info.Name[:], utunControl)
	if err := unix.IoctlCtlInfo(probe, &info); err != nil {
		_ = unix.Close(probe)
		return nil, err
	}
	ctlID := info.Id
	_ = unix.Close(probe)

	var last error
	for unit := uint32(1); unit <= 64; unit++ {
		fd, err := unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, 2)
		if err != nil {
			return nil, err
		}
		err = unix.Connect(fd, &unix.SockaddrCtl{ID: ctlID, Unit: unit})
		if err != nil {
			_ = unix.Close(fd)
			last = err
			continue
		}
		ifname, err := unix.GetsockoptString(fd, 2, 2)
		if err != nil {
			_ = unix.Close(fd)
			return nil, err
		}
		ifname = strings.TrimRight(ifname, "\x00")
		if name != "" && ifname != name {
			_ = unix.Close(fd)
			continue
		}
		return &Device{f: os.NewFile(uintptr(fd), ifname), name: ifname, hdr: true}, nil
	}
	if last == nil {
		last = fmt.Errorf("свободный utun не найден")
	}
	return nil, last
}

// PollPacket ждёт пакет не дольше timeout. Так остановка не зависает в чтении utun:
// закрытие дескриптора из другого потока на macOS часто не будит Read.
func (d *Device) PollPacket(buf []byte, timeout time.Duration) (int, error) {
	if d == nil {
		return 0, io.EOF
	}
	if d.framed || d.f == nil {
		return d.ReadPacket(buf)
	}
	fd := int(d.f.Fd())
	ms := int(timeout / time.Millisecond)
	if ms < 1 {
		ms = 1
	}
	pfd := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for {
		n, err := unix.Poll(pfd, ms)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return 0, err
		}
		if n == 0 {
			return 0, os.ErrDeadlineExceeded
		}
		if pfd[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 && pfd[0].Revents&unix.POLLIN == 0 {
			return 0, io.EOF
		}
		break
	}
	if !d.hdr {
		return unix.Read(fd, buf)
	}
	tmp := make([]byte, len(buf)+4)
	n, err := unix.Read(fd, tmp)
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
