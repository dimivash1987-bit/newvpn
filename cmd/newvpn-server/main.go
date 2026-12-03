package main

import (
	"crypto/rand"
	"encoding/base64"
	"flag"
	"fmt"
	"log"
	"os"

	"newvpn/internal/cli"
	"newvpn/internal/config"
	"newvpn/internal/server"
	"newvpn/internal/tlsutil"
	"newvpn/internal/version"
)

func main() {
	log.SetFlags(log.LstdFlags)
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version", "-version", "--version":
			fmt.Println(version.Version)
			return
		case "gen-password":
			buf := make([]byte, 24)
			if _, err := rand.Read(buf); err != nil {
				log.Fatal(err)
			}
			fmt.Println(base64.RawURLEncoding.EncodeToString(buf))
			return
		case "gen-cert":
			if err := genCert(os.Args[2:]); err != nil {
				log.Fatal(err)
			}
			return
		}
	}

	fs := flag.NewFlagSet("newvpn-server", flag.ExitOnError)
	fs.SetOutput(os.Stderr)
	cfgPath := fs.String("config", "", "путь к server.json")
	_ = fs.Parse(os.Args[1:])
	if *cfgPath == "" {
		log.Fatal("укажите -config")
	}
	cfg, err := config.LoadServer(*cfgPath)
	if err != nil {
		log.Fatal(err)
	}
	srv, err := server.New(cfg)
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := cli.NotifyContext()
	defer stop()
	if err := srv.Run(ctx); err != nil {
		log.Fatal(err)
	}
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
	fmt.Println("самоподписанный сертификат годится для проверки. Для сервера в сети выпустите сертификат своего домена.")
	return nil
}
