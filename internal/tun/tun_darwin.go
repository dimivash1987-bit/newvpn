//go:build darwin

package tun

import (
	"fmt"
	"os"
	"strings"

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
