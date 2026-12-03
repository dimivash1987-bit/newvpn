//go:build linux

package tun

import (
	"bytes"
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

func Open(name string) (*Device, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("не удалось открыть /dev/net/tun: %w", err)
	}
	var req struct {
		Name  [16]byte
		Flags uint16
		_     [22]byte
	}
	if name == "" {
		name = "nvpn%d"
	}
	copy(req.Name[:], name)
	req.Flags = unix.IFF_TUN | unix.IFF_NO_PI
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.TUNSETIFF), uintptr(unsafe.Pointer(&req)))
	if errno != 0 {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("TUNSETIFF: %w", errno)
	}
	assigned := string(bytes.TrimRight(req.Name[:], "\x00"))
	return &Device{f: os.NewFile(uintptr(fd), assigned), name: assigned}, nil
}
