// Выпуск сертификата Let's Encrypt по проверке HTTP-01.
// Домен должен указывать на эту машину, а порт 80 — быть свободен.
package acme

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/mail"
	"os"
	"path/filepath"
	"strings"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge/http01"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/registration"
)

// Options задаёт, какой сертификат выпустить и куда его положить.
type Options struct {
	Domain  string
	Email   string
	Dir     string
	Staging bool
}

type accountUser struct {
	email string
	key   crypto.PrivateKey
	reg   *registration.Resource
}

func (u *accountUser) GetEmail() string                        { return u.email }
func (u *accountUser) GetRegistration() *registration.Resource { return u.reg }
func (u *accountUser) GetPrivateKey() crypto.PrivateKey        { return u.key }

type storedAccount struct {
	Email  string                 `json:"email"`
	URI    string                 `json:"uri"`
	KeyPEM string                 `json:"key_pem"`
	Reg    *registration.Resource `json:"registration,omitempty"`
}

// Obtain запрашивает сертификат и записывает fullchain.pem и privkey.pem в Dir.
func Obtain(w io.Writer, opts Options) (certPath, keyPath string, err error) {
	if w == nil {
		w = io.Discard
	}
	domain := strings.TrimSpace(opts.Domain)
	if err := checkDomain(domain); err != nil {
		return "", "", err
	}
	if _, err := mail.ParseAddress(opts.Email); err != nil || !strings.Contains(opts.Email, "@") {
		return "", "", errors.New("укажите почту для уведомлений Let's Encrypt")
	}
	if opts.Dir == "" {
		return "", "", errors.New("не задан каталог для сертификата")
	}
	if err := os.MkdirAll(opts.Dir, 0o700); err != nil {
		return "", "", err
	}
	ln, err := net.Listen("tcp", ":80")
	if err != nil {
		return "", "", fmt.Errorf("порт 80 занят или недоступен. Остановите веб-сервер на 80 порту и запустите программу от администратора: %w", err)
	}
	_ = ln.Close()

	user, err := loadUser(opts)
	if err != nil {
		return "", "", err
	}
	config := lego.NewConfig(user)
	if opts.Staging {
		config.CADirURL = lego.LEDirectoryStaging
		fmt.Fprintln(w, "Тестовый сервер Let's Encrypt. Такой сертификат браузер не примет.")
	} else {
		config.CADirURL = lego.LEDirectoryProduction
	}
	config.Certificate.KeyType = certcrypto.EC256
	client, err := lego.NewClient(config)
	if err != nil {
		return "", "", err
	}
	if err := client.Challenge.SetHTTP01Provider(http01.NewProviderServer("", "80")); err != nil {
		return "", "", err
	}
	if user.reg == nil || user.reg.URI == "" {
		fmt.Fprintf(w, "Регистрация учётной записи %s\n", opts.Email)
		reg, err := client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return "", "", fmt.Errorf("регистрация в Let's Encrypt: %w", err)
		}
		user.reg = reg
		if err := saveUser(opts, user); err != nil {
			return "", "", err
		}
	}
	fmt.Fprintf(w, "Запрос сертификата для %s. Проверка идёт через http://%s/.well-known/acme-challenge/\n", domain, domain)
	res, err := client.Certificate.Obtain(certificate.ObtainRequest{
		Domains: []string{domain},
		Bundle:  true,
	})
	if err != nil {
		return "", "", fmt.Errorf("Let's Encrypt: %w", err)
	}
	certPath = filepath.Join(opts.Dir, "fullchain.pem")
	keyPath = filepath.Join(opts.Dir, "privkey.pem")
	if err := writePEM(certPath, res.Certificate, 0o644); err != nil {
		return "", "", err
	}
	if err := writePEM(keyPath, res.PrivateKey, 0o600); err != nil {
		return "", "", err
	}
	fmt.Fprintf(w, "Сертификат записан: %s\nКлюч записан: %s\n", certPath, keyPath)
	return certPath, keyPath, nil
}

func checkDomain(domain string) error {
	if domain == "" || strings.ContainsAny(domain, " /\\") || net.ParseIP(domain) != nil || !strings.Contains(domain, ".") {
		return errors.New("укажите домен, например vpn.example.com")
	}
	return nil
}

func accountPath(opts Options) string {
	name := "acme-account.json"
	if opts.Staging {
		name = "acme-account-staging.json"
	}
	return filepath.Join(opts.Dir, name)
}

func loadUser(opts Options) (*accountUser, error) {
	path := accountPath(opts)
	data, err := os.ReadFile(path)
	if err != nil {
		if !os.IsNotExist(err) {
			return nil, err
		}
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		return &accountUser{email: opts.Email, key: key}, nil
	}
	var stored storedAccount
	if err := json.Unmarshal(data, &stored); err != nil {
		return nil, fmt.Errorf("файл учётной записи %s повреждён: %w", path, err)
	}
	if stored.Email != opts.Email {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		return &accountUser{email: opts.Email, key: key}, nil
	}
	key, err := parseKey(stored.KeyPEM)
	if err != nil {
		return nil, err
	}
	user := &accountUser{email: stored.Email, key: key}
	if stored.URI != "" {
		user.reg = &registration.Resource{URI: stored.URI}
		if stored.Reg != nil && stored.Reg.URI != "" {
			user.reg = stored.Reg
		}
	}
	return user, nil
}

func saveUser(opts Options, user *accountUser) error {
	pemKey, err := marshalKey(user.key)
	if err != nil {
		return err
	}
	stored := storedAccount{
		Email:  user.email,
		KeyPEM: pemKey,
		Reg:    user.reg,
	}
	if user.reg != nil {
		stored.URI = user.reg.URI
	}
	data, err := json.MarshalIndent(stored, "", "  ")
	if err != nil {
		return err
	}
	return writePEM(accountPath(opts), append(data, '\n'), 0o600)
}

func marshalKey(key crypto.PrivateKey) (string, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), nil
}

func parseKey(s string) (crypto.PrivateKey, error) {
	block, _ := pem.Decode([]byte(s))
	if block == nil {
		return nil, errors.New("в файле учётной записи нет ключа")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	return key, nil
}

func writePEM(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
