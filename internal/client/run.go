package client

import (
	"context"
	"errors"

	"newvpn/internal/config"
	"newvpn/internal/httpproxy"
	"newvpn/internal/socks"
)

// Run поднимает локальные прокси и, если включено, TUN, пока ctx не отменён.
// status может быть nil. Он вызывается, когда сессия с сервером установлена или оборвалась.
func Run(ctx context.Context, cfg config.Client, status StatusFunc) error {
	cfg, err := config.PrepareClient(cfg)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	d, err := New(cfg)
	if err != nil {
		return err
	}
	defer d.Close()
	d.SetStatusFunc(status)
	tunOn := cfg.Tun != nil && cfg.Tun.Enabled
	if tunOn {
		stopTun, err := StartTUN(ctx, d, cfg)
		if err != nil {
			return err
		}
		if stopTun != nil {
			defer stopTun()
		}
	} else if _, err := d.Session(ctx); err != nil {
		return err
	}
	if cfg.SOCKS == "" && cfg.HTTP == "" {
		if !tunOn {
			return errors.New("не задан ни socks, ни http, ни tun")
		}
		<-ctx.Done()
		return nil
	}
	errCh := make(chan error, 2)
	if cfg.SOCKS != "" {
		go func() { errCh <- socks.Serve(ctx, cfg.SOCKS, d.DialContext, d) }()
	}
	if cfg.HTTP != "" {
		go func() { errCh <- httpproxy.Serve(ctx, cfg.HTTP, d.DialContext) }()
	}
	select {
	case <-ctx.Done():
		return nil
	case err := <-errCh:
		if errors.Is(err, context.Canceled) {
			return nil
		}
		return err
	}
}
