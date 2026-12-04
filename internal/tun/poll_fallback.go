//go:build !darwin

package tun

import "time"

func (d *Device) PollPacket(buf []byte, _ time.Duration) (int, error) {
	return d.ReadPacket(buf)
}
