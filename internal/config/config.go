package config

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
)

const examplePassword = "replace-with-long-random-secret"

// Server — настройка сервера.
type Server struct {
	Listen   string     `json:"listen"`
	Cert     string     `json:"cert"`
	Key      string     `json:"key"`
	Password string     `json:"password"`
	SiteDir  string     `json:"site_dir"`
	Tun      *ServerTun `json:"tun"`
}

// ServerTun — необязательный полный туннель. Нужен Linux и права администратора.
type ServerTun struct {
	Enabled bool   `json:"enabled"`
	Name    string `json:"name"`
	Address string `json:"address"`
	MTU     int    `json:"mtu"`
	NAT     bool   `json:"nat"`
}

// Client — настройка клиента.
type Client struct {
	Server      string     `json:"server"`
	SNI         string     `json:"sni"`
	Password    string     `json:"password"`
	Fingerprint string     `json:"fingerprint"`
	Pin         string     `json:"pin"`
	CAFile      string     `json:"ca_file"`
	Insecure    bool       `json:"insecure"`
	SOCKS       string     `json:"socks"`
	HTTP        string     `json:"http"`
	Tun         *ClientTun `json:"tun"`
}

// ClientTun — полный туннель на macOS и Linux. На Windows выключен.
type ClientTun struct {
	Enabled bool   `json:"enabled"`
	Address string `json:"address"`
	Peer    string `json:"peer"`
	MTU     int    `json:"mtu"`
}

func LoadServer(path string) (Server, error) {
	var cfg Server
	if err := read(path, &cfg); err != nil {
		return cfg, err
	}
	if cfg.Listen == "" {
		cfg.Listen = ":443"
	}
	if cfg.Cert == "" || cfg.Key == "" {
		return cfg, fmt.Errorf("в %s нужны cert и key", path)
	}
	if err := checkPassword(cfg.Password); err != nil {
		return cfg, err
	}
	if cfg.Tun != nil && cfg.Tun.Enabled {
		if cfg.Tun.Name == "" {
			cfg.Tun.Name = "nvpn0"
		}
		if cfg.Tun.Address == "" {
			cfg.Tun.Address = "10.77.0.1/24"
		}
		if cfg.Tun.MTU == 0 {
			cfg.Tun.MTU = 1280
		}
	}
	return cfg, nil
}

func LoadClient(path string) (Client, error) {
	var cfg Client
	if err := read(path, &cfg); err != nil {
		return cfg, err
	}
	if cfg.Server == "" {
		return cfg, fmt.Errorf("в %s нужен server", path)
	}
	if _, _, err := net.SplitHostPort(cfg.Server); err != nil {
		return cfg, fmt.Errorf("server должен быть host:port: %w", err)
	}
	if cfg.SNI == "" {
		host, _, _ := net.SplitHostPort(cfg.Server)
		cfg.SNI = host
	}
	if err := checkPassword(cfg.Password); err != nil {
		return cfg, err
	}
	if cfg.Fingerprint == "" {
		cfg.Fingerprint = "safari"
	}
	tunOn := cfg.Tun != nil && cfg.Tun.Enabled
	if cfg.SOCKS == "" && cfg.HTTP == "" && !tunOn {
		cfg.SOCKS = "127.0.0.1:1080"
	}
	if cfg.Tun != nil && cfg.Tun.Enabled {
		if cfg.Tun.Address == "" {
			cfg.Tun.Address = "10.77.0.2/32"
		}
		if cfg.Tun.Peer == "" {
			cfg.Tun.Peer = "10.77.0.1"
		}
		if cfg.Tun.MTU == 0 {
			cfg.Tun.MTU = 1280
		}
	}
	return cfg, nil
}

func checkPassword(p string) error {
	if strings.TrimSpace(p) == "" {
		return fmt.Errorf("задайте пароль длиннее 12 символов")
	}
	if p == examplePassword {
		return fmt.Errorf("замените пароль из примера; сгенерируйте его командой newvpn-server gen-password")
	}
	if len(p) < 12 {
		return fmt.Errorf("пароль короче 12 символов")
	}
	return nil
}

func read(path string, dest any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dest); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}
