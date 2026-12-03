package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"os"

	"newvpn/internal/cli"
	"newvpn/internal/client"
	"newvpn/internal/config"
	"newvpn/internal/httpproxy"
	"newvpn/internal/socks"
	"newvpn/internal/version"
)

func main() {
	log.SetFlags(log.LstdFlags)
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version", "-version", "--version":
			fmt.Println(version.Version)
			return
		}
	}
	fs := flag.NewFlagSet("newvpn-client", flag.ExitOnError)
	cfgPath := fs.String("config", "", "путь к client.json")
	_ = fs.Parse(os.Args[1:])
	if *cfgPath == "" {
		log.Fatal("укажите -config")
	}
	cfg, err := config.LoadClient(*cfgPath)
	if err != nil {
		log.Fatal(err)
	}
	d, err := client.New(cfg)
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := cli.NotifyContext()
	defer stop()

	if cfg.Tun != nil && cfg.Tun.Enabled {
		if err := client.StartTUN(ctx, d, cfg); err != nil {
			log.Fatal(err)
		}
	}
	if cfg.SOCKS == "" && cfg.HTTP == "" {
		log.Fatal(errors.New("не задан ни socks, ни http, ни tun"))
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
	case err := <-errCh:
		if err != nil {
			log.Fatal(err)
		}
	}
}
