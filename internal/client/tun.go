package client

import (
	"context"
	"errors"
	"log"
	"net"
	"os"
	"runtime"

	"newvpn/internal/config"
	"newvpn/internal/tun"
)

// StartTUN поднимает локальный интерфейс и гонит через него IP-пакеты.
// На Windows полный туннель не включается: там работают SOCKS и HTTP.
func StartTUN(ctx context.Context, d *Dialer, cfg config.Client) error {
	if runtime.GOOS == "windows" {
		return errors.New("на Windows полный TUN не включается, укажите socks или http")
	}
	if cfg.Tun == nil || !cfg.Tun.Enabled {
		return nil
	}
	dev, err := tun.Open("")
	if err != nil {
		return err
	}
	host, _, err := net.SplitHostPort(cfg.Server)
	if err != nil {
		_ = dev.Close()
		return err
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		_ = dev.Close()
		return err
	}
	if runtime.GOOS == "darwin" && os.Geteuid() != 0 {
		d.emit(false, "Запрос прав администратора…")
	}
	cleanup, err := tun.SetupClient(dev.Name(), cfg.Tun.Address, cfg.Tun.Peer, cfg.Tun.MTU, ips)
	if err != nil {
		_ = dev.Close()
		return err
	}
	d.SetPacketHandler(func(pkt []byte) {
		_, _ = dev.WritePacket(pkt)
	})
	if _, err := d.Session(ctx); err != nil {
		cleanup()
		_ = dev.Close()
		return err
	}
	if !d.TunOK() {
		cleanup()
		_ = dev.Close()
		return errors.New("сервер не включил пакетный режим")
	}
	log.Printf("TUN %s %s", dev.Name(), cfg.Tun.Address)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, err := dev.ReadPacket(buf)
			if n > 0 {
				pkt := append([]byte(nil), buf[:n]...)
				if err := d.SendPacket(ctx, pkt); err != nil {
					log.Printf("пакет: %v", err)
				}
			}
			if err != nil {
				return
			}
		}
	}()
	go func() {
		<-ctx.Done()
		cleanup()
		_ = dev.Close()
	}()
	return nil
}
