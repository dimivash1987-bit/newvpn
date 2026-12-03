package config

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
)

const examplePassword = "replace-with-long-random-secret"

// Server — настройка сервера.
type Server struct {
	Listen   string     `json:"listen"`
	Domain   string     `json:"domain"`
	Email    string     `json:"email"`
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

// NewServer — пустые настройки с разумными значениями по умолчанию.
func NewServer() Server {
	cfg := Server{Listen: ":443"}
	normalizeServer(&cfg)
	return cfg
}

// NewClient — пустые настройки клиента.
func NewClient() Client {
	cfg := Client{}
	normalizeClient(&cfg)
	return cfg
}

// DefaultClientPath — файл настроек в каталоге конфигурации пользователя.
func DefaultClientPath() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "client.json"
	}
	return filepath.Join(dir, "newvpn", "client.json")
}

func LoadServer(path string) (Server, error) {
	cfg, err := ReadServer(path)
	if err != nil {
		return cfg, err
	}
	return PrepareServer(cfg)
}

// ReadServer читает файл без проверки, что сервер уже можно запускать.
func ReadServer(path string) (Server, error) {
	var cfg Server
	if err := read(path, &cfg); err != nil {
		return cfg, err
	}
	normalizeServer(&cfg)
	return cfg, nil
}

// PrepareServer проверяет, что по настройкам можно слушать порт.
func PrepareServer(cfg Server) (Server, error) {
	normalizeServer(&cfg)
	if cfg.Cert == "" || cfg.Key == "" {
		return cfg, fmt.Errorf("нужны сертификат и ключ: получите их через Let's Encrypt или укажите пути")
	}
	if err := checkPassword(cfg.Password); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func SaveServer(path string, cfg Server) error {
	normalizeServer(&cfg)
	return writeJSON(path, cfg)
}

func LoadClient(path string) (Client, error) {
	cfg, err := ReadClient(path)
	if err != nil {
		return cfg, err
	}
	return PrepareClient(cfg)
}

// ReadClient читает файл без проверки, что уже можно подключаться.
func ReadClient(path string) (Client, error) {
	var cfg Client
	if err := read(path, &cfg); err != nil {
		return cfg, err
	}
	normalizeClient(&cfg)
	return cfg, nil
}

// PrepareClient проверяет адрес сервера и пароль.
func PrepareClient(cfg Client) (Client, error) {
	normalizeClient(&cfg)
	if cfg.Server == "" {
		return cfg, fmt.Errorf("укажите адрес сервера, например vpn.example.com:443")
	}
	if _, _, err := net.SplitHostPort(cfg.Server); err != nil {
		return cfg, fmt.Errorf("адрес сервера должен быть host:port: %w", err)
	}
	if cfg.SNI == "" {
		host, _, _ := net.SplitHostPort(cfg.Server)
		cfg.SNI = host
	}
	if err := checkPassword(cfg.Password); err != nil {
		return cfg, err
	}
	if !knownFingerprint(cfg.Fingerprint) {
		return cfg, fmt.Errorf("отпечаток %q не поддерживается", cfg.Fingerprint)
	}
	return cfg, nil
}

func SaveClient(path string, cfg Client) error {
	normalizeClient(&cfg)
	return writeJSON(path, cfg)
}

// RandomPassword возвращает новый общий пароль.
func RandomPassword() (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// Fingerprints — допустимые отпечатки ClientHello.
func Fingerprints() []string {
	return []string{"safari", "chrome", "firefox", "ios", "edge"}
}

func knownFingerprint(name string) bool {
	for _, f := range Fingerprints() {
		if f == name {
			return true
		}
	}
	return false
}

func normalizeServer(cfg *Server) {
	if cfg.Listen == "" {
		cfg.Listen = ":443"
	}
	cfg.Domain = strings.TrimSpace(cfg.Domain)
	cfg.Email = strings.TrimSpace(cfg.Email)
	if cfg.Tun == nil {
		cfg.Tun = &ServerTun{Name: "nvpn0", Address: "10.77.0.1/24", MTU: 1280, NAT: true}
	}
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

func normalizeClient(cfg *Client) {
	if cfg.Fingerprint == "" {
		cfg.Fingerprint = "safari"
	}
	if cfg.SOCKS == "" && cfg.HTTP == "" && (cfg.Tun == nil || !cfg.Tun.Enabled) {
		cfg.SOCKS = "127.0.0.1:1080"
	}
	if cfg.Tun == nil {
		cfg.Tun = &ClientTun{Address: "10.77.0.2/32", Peer: "10.77.0.1", MTU: 1280}
	}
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

func writeJSON(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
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
