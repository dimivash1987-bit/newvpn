package client

import (
	"context"
	"errors"

	"newvpn/internal/config"
	"newvpn/internal/httpproxy"
	"newvpn/internal/socks"
)

// Run поднимает локальные прокси и, если включено, TUN, пока ctx не отменён.
func Run(ctx context.Context, cfg config.Client) error {
	cfg, err := config.PrepareClient(cfg)
	if err != nil {
		return err
	}
	d, err := New(cfg)
	if err != nil {
		return err
	}
	if cfg.Tun != nil && cfg.Tun.Enabled {
		if err := StartTUN(ctx, d, cfg); err != nil {
			return err
		}
	}
	if cfg.SOCKS == "" && cfg.HTTP == "" {
		return errors.New("не задан ни socks, ни http, ни tun")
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
