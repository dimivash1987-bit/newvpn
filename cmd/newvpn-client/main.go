package main

import (
	"flag"
	"fmt"
	"log"
	"os"

	"newvpn/internal/cli"
	"newvpn/internal/client"
	"newvpn/internal/config"
	"newvpn/internal/tun"
	"newvpn/internal/version"
)

func main() {
	log.SetFlags(log.LstdFlags)
	if code, ok := tun.Helper(os.Args[1:]); ok {
		os.Exit(code)
	}
	args := os.Args[1:]
	if len(args) > 0 {
		switch args[0] {
		case "version", "-version", "--version":
			fmt.Println(version.Version)
			return
		}
	}
	fs := flag.NewFlagSet("newvpn-client", flag.ExitOnError)
	fs.SetOutput(os.Stderr)
	cfgPath := fs.String("config", "", "файл настроек")
	runNow := fs.Bool("run", false, "сразу подключиться без меню и окна")
	if err := fs.Parse(args); err != nil {
		os.Exit(2)
	}
	path := *cfgPath
	if path == "" {
		path = config.DefaultClientPath()
	}
	if *runNow {
		cfg, err := config.LoadClient(path)
		if err != nil {
			log.Fatal(err)
		}
		ctx, stop := cli.NotifyContext()
		defer stop()
		if err := client.Run(ctx, cfg, nil); err != nil {
			log.Fatal(err)
		}
		return
	}
	startInteractive(path)
}
