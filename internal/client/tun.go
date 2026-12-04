package client

import (
	"context"
	"errors"
	"log"
	"net"
	"os"
	"sync"
	"time"

	"newvpn/internal/config"
	"newvpn/internal/tun"
)

// StartTUN поднимает локальный интерфейс и гонит через него IP-пакеты.
// Возвращённая функция снимает интерфейс и дожидается, пока маршруты исчезнут.
func StartTUN(ctx context.Context, d *Dialer, cfg config.Client) (func(), error) {
	if cfg.Tun == nil || !cfg.Tun.Enabled {
		return nil, nil
	}
	host, _, err := net.SplitHostPort(cfg.Server)
	if err != nil {
		return nil, err
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return nil, err
	}
	if _, err := d.Session(ctx); err != nil {
		return nil, err
	}
	if !d.TunOK() {
		return nil, errors.New("сервер не включил пакетный режим")
	}
	address, peer, mtu := d.Tunnel()
	if tun.NeedsElevation() {
		d.emit(false, "Запрос прав администратора…")
	}
	dev, cleanup, err := tun.OpenElevated(address, peer, mtu, ips)
	if err != nil {
		return nil, err
	}
	d.SetPacketHandler(func(pkt []byte) {
		_, _ = dev.WritePacket(pkt)
	})
	log.Printf("TUN %s %s", dev.Name(), address)
	d.emit(true, "Подключено к "+cfg.Server)
	halt := make(chan struct{})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		buf := make([]byte, 64*1024)
		for {
			select {
			case <-halt:
				return
			case <-ctx.Done():
				return
			default:
			}
			n, err := dev.PollPacket(buf, 200*time.Millisecond)
			if n > 0 {
				pkt := append([]byte(nil), buf[:n]...)
				if err := d.SendPacket(ctx, pkt); err != nil && ctx.Err() == nil {
					log.Printf("пакет: %v", err)
				}
			}
			if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
				return
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			close(halt)
			if dev.Raw() {
				select {
				case <-stopped:
				case <-time.After(time.Second):
				}
			}
			if cleanup != nil {
				cleanup()
			}
			_ = dev.Close()
			select {
			case <-stopped:
			case <-time.After(4 * time.Second):
			}
		})
	}, nil
}
