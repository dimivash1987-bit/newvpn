package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"strings"

	"newvpn/internal/cli"
	"newvpn/internal/config"
	"newvpn/internal/daemon"
	"newvpn/internal/server"
	"newvpn/internal/setup"
	"newvpn/internal/tlsutil"
	"newvpn/internal/version"
)

func main() {
	log.SetFlags(log.LstdFlags)
	args := os.Args[1:]
	if len(args) > 0 {
		switch args[0] {
		case "version", "-version", "--version":
			fmt.Println(version.Version)
			return
		case "gen-password":
			pass, err := config.RandomPassword()
			if err != nil {
				log.Fatal(err)
			}
			fmt.Println(pass)
			return
		case "gen-cert":
			if err := genCert(args[1:]); err != nil {
				log.Fatal(err)
			}
			return
		case "setup", "-setup":
			setup.ServerMenu(flagConfig(args[1:]))
			return
		}
	}

	fs := flag.NewFlagSet("newvpn-server", flag.ExitOnError)
	fs.SetOutput(os.Stderr)
	cfgPath := fs.String("config", "", "путь к server.json; без флага открывается меню")
	background := fs.Bool("background", false, "запустить сервер в фоне и вернуть оболочку")
	stop := fs.Bool("stop", false, "остановить фоновый сервер")
	if err := fs.Parse(args); err != nil {
		os.Exit(2)
	}
	if strings.TrimSpace(*cfgPath) == "" {
		setup.ServerMenu("")
		return
	}
	if *background && *stop {
		log.Fatal("укажите либо -background, либо -stop")
	}
	logPath, pidPath := daemon.Paths(*cfgPath)
	if *stop {
		if err := daemon.Stop(pidPath); err != nil {
			log.Fatal(err)
		}
		fmt.Println("Фоновому серверу отправлен сигнал остановки")
		return
	}
	if *background {
		exe, err := os.Executable()
		if err != nil {
			log.Fatal(err)
		}
		pid, err := daemon.Start(exe, []string{"-config", *cfgPath}, logPath, pidPath)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("Сервер запущен в фоне, pid %d\nЖурнал: %s\n", pid, logPath)
		return
	}
	daemon.WriteOwnPID()
	cfg, err := config.LoadServer(*cfgPath)
	if err != nil {
		daemon.ClearOwnPID()
		log.Fatal(err)
	}
	srv, err := server.New(cfg)
	if err != nil {
		daemon.ClearOwnPID()
		log.Fatal(err)
	}
	ctx, stopSignals := cli.NotifyContext()
	defer stopSignals()
	err = srv.Run(ctx)
	daemon.ClearOwnPID()
	if err != nil {
		log.Fatal(err)
	}
}

func flagConfig(args []string) string {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	path := fs.String("config", "", "файл настроек")
	_ = fs.Parse(args)
	return *path
}

func genCert(args []string) error {
	fs := flag.NewFlagSet("gen-cert", flag.ContinueOnError)
	host := fs.String("host", "localhost", "имя в сертификате")
	out := fs.String("out", "certs", "каталог для fullchain.pem и privkey.pem")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cert, key, err := tlsutil.WriteCert(*out, *host)
	if err != nil {
		return err
	}
	fmt.Printf("сертификат %s\nключ %s\n", cert, key)
	fmt.Println("самоподписанный сертификат годится для проверки. Для сервера в сети получите сертификат Let's Encrypt из меню.")
	return nil
}
