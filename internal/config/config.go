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

// Client — то, что задаёт пользователь: адрес, пароль и режим TUN.
// SNI берётся из адреса. Адрес в туннеле, сосед и MTU присылает сервер.
// Остальные поля нужны только программе и в файл не записываются.
type Client struct {
	Server      string     `json:"server"`
	Password    string     `json:"password"`
	SNI         string     `json:"-"`
	Fingerprint string     `json:"-"`
	Pin         string     `json:"-"`
	CAFile      string     `json:"-"`
	Insecure    bool       `json:"-"`
	SOCKS       string     `json:"-"`
	HTTP        string     `json:"-"`
	Tun         *ClientTun `json:"-"`
}

// ClientTun — полный туннель на macOS и Linux. На Windows выключен.
// Адрес, сосед и MTU заполняет сервер после входа.
type ClientTun struct {
	Enabled bool   `json:"enabled"`
	Address string `json:"address"`
	Peer    string `json:"peer"`
	MTU     int    `json:"mtu"`
}

// Endpoint — один сервер в списке клиента. Настройки не общие.
type Endpoint struct {
	Address  string `json:"address"`
	Password string `json:"password"`
	Tun      bool   `json:"tun"`
}

// Settings — файл клиента: несколько серверов и номер выбранного.
type Settings struct {
	Current int        `json:"current"`
	Servers []Endpoint `json:"servers"`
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
	settings, err := ReadSettings(path)
	if err != nil {
		return Client{}, err
	}
	return PrepareClient(settings.Active())
}

// ReadClient читает выбранный сервер, без проверки пароля.
func ReadClient(path string) (Client, error) {
	settings, err := ReadSettings(path)
	if err != nil {
		return Client{}, err
	}
	return settings.Active(), nil
}

// ReadSettings читает список серверов. Старый файл с одним server/password тоже подходит.
func ReadSettings(path string) (Settings, error) {
	f, err := os.Open(path)
	if err != nil {
		return Settings{}, err
	}
	defer f.Close()
	var settings Settings
	if err := json.NewDecoder(f).Decode(&settings); err != nil {
		return Settings{}, fmt.Errorf("%s: %w", path, err)
	}
	settings.normalize()
	return settings, nil
}

// NewSettings — пустой список с одной незаполненной строкой.
func NewSettings() Settings {
	settings := Settings{}
	settings.normalize()
	return settings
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
		cfg.Fingerprint = "safari"
	}
	return cfg, nil
}

func SaveSettings(path string, settings Settings) error {
	settings.normalize()
	return writeJSON(path, settings)
}

func (s *Settings) normalize() {
	if len(s.Servers) == 0 {
		s.Servers = []Endpoint{{}}
	}
	if s.Current < 0 || s.Current >= len(s.Servers) {
		s.Current = 0
	}
}

// CurrentEndpoint — копия настроек выбранного сервера.
func (s *Settings) CurrentEndpoint() Endpoint {
	s.normalize()
	return s.Servers[s.Current]
}

// SetCurrent записывает настройки выбранного сервера.
func (s *Settings) SetCurrent(ep Endpoint) {
	s.normalize()
	s.Servers[s.Current] = ep
}

// Select делает сервер с этим номером текущим.
func (s *Settings) Select(i int) {
	s.normalize()
	if i >= 0 && i < len(s.Servers) {
		s.Current = i
	}
}

// Add добавляет пустой сервер и выбирает его.
func (s *Settings) Add() {
	s.normalize()
	s.Servers = append(s.Servers, Endpoint{})
	s.Current = len(s.Servers) - 1
}

// DeleteCurrent убирает выбранный сервер. Последнюю строку очищает, но не удаляет.
func (s *Settings) DeleteCurrent() {
	s.normalize()
	if len(s.Servers) == 1 {
		s.Servers[0] = Endpoint{}
		s.Current = 0
		return
	}
	i := s.Current
	s.Servers = append(s.Servers[:i], s.Servers[i+1:]...)
	if s.Current >= len(s.Servers) {
		s.Current = len(s.Servers) - 1
	}
}

// Active собирает настройки подключения для выбранного сервера.
func (s Settings) Active() Client {
	s.normalize()
	ep := s.Servers[s.Current]
	cfg := Client{
		Server:   ep.Address,
		Password: ep.Password,
		Tun:      &ClientTun{Enabled: ep.Tun},
	}
	normalizeClient(&cfg)
	return cfg
}

func (s *Settings) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if v, ok := raw["servers"]; ok {
		var list []Endpoint
		if err := json.Unmarshal(v, &list); err != nil {
			return err
		}
		s.Servers = list
		if v, ok := raw["current"]; ok {
			if err := json.Unmarshal(v, &s.Current); err != nil {
				return err
			}
		}
		return nil
	}
	ep := Endpoint{}
	if v, ok := raw["server"]; ok {
		if err := json.Unmarshal(v, &ep.Address); err != nil {
			return err
		}
	}
	if v, ok := raw["address"]; ok && ep.Address == "" {
		if err := json.Unmarshal(v, &ep.Address); err != nil {
			return err
		}
	}
	if v, ok := raw["password"]; ok {
		if err := json.Unmarshal(v, &ep.Password); err != nil {
			return err
		}
	}
	if v, ok := raw["tun"]; ok {
		on, err := tunFlag(v)
		if err != nil {
			return err
		}
		ep.Tun = on
	}
	s.Servers = []Endpoint{ep}
	s.Current = 0
	return nil
}

func tunFlag(raw json.RawMessage) (bool, error) {
	var on bool
	if err := json.Unmarshal(raw, &on); err == nil {
		return on, nil
	}
	var old struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.Unmarshal(raw, &old); err != nil {
		return false, err
	}
	return old.Enabled, nil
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
	if cfg.SOCKS == "" {
		cfg.SOCKS = "127.0.0.1:1080"
	}
	if cfg.HTTP == "" {
		cfg.HTTP = "127.0.0.1:8080"
	}
	if cfg.Tun == nil {
		cfg.Tun = &ClientTun{}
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
