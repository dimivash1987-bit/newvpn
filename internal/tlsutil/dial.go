package tlsutil

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"
)

// Client описывает, как клиент устанавливает TLS к своему серверу.
type Client struct {
	Server      string
	SNI         string
	Fingerprint string
	Pin         string
	CAFile      string
	Insecure    bool
}

// Dial открывает TCP и TLS. Отпечаток ClientHello берётся у обычного браузера,
// потому что клиент ставится на пользовательский компьютер и снаружи должен
// быть похож на посещение сайта, а не на отдельный VPN-протокол.
func Dial(ctx context.Context, cfg Client) (net.Conn, error) {
	hello, err := helloID(cfg.Fingerprint)
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Timeout: 15 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", cfg.Server)
	if err != nil {
		return nil, err
	}
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}
	uconn := utls.UClient(raw, &utls.Config{
		ServerName:         cfg.SNI,
		InsecureSkipVerify: true,
		NextProtos:         []string{"h2", "http/1.1"},
	}, hello)
	uconn.SetSNI(cfg.SNI)
	if err := uconn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("tls: %w", err)
	}
	if err := verify(uconn.ConnectionState(), cfg); err != nil {
		_ = uconn.Close()
		return nil, err
	}
	return uconn, nil
}

func helloID(name string) (utls.ClientHelloID, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "safari":
		return utls.HelloSafari_Auto, nil
	case "chrome":
		return utls.HelloChrome_Auto, nil
	case "firefox":
		return utls.HelloFirefox_Auto, nil
	case "ios":
		return utls.HelloIOS_Auto, nil
	case "edge":
		return utls.HelloEdge_Auto, nil
	default:
		return utls.ClientHelloID{}, fmt.Errorf("неизвестный отпечаток %q (safari, chrome, firefox, ios, edge)", name)
	}
}

func verify(state utls.ConnectionState, cfg Client) error {
	if cfg.Insecure {
		return nil
	}
	if len(state.PeerCertificates) == 0 {
		return errors.New("сервер не предъявил сертификат")
	}
	leaf := state.PeerCertificates[0]
	if err := leaf.VerifyHostname(cfg.SNI); err != nil {
		return fmt.Errorf("имя в сертификате не совпадает с sni %s: %w", cfg.SNI, err)
	}
	if cfg.Pin != "" {
		want, err := ParsePin(cfg.Pin)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
		if !hmac.Equal(sum[:], want) {
			return errors.New("открытый ключ сервера не совпадает с pin")
		}
	}
	if cfg.CAFile != "" {
		return verifyPool(leaf, state.PeerCertificates, cfg.SNI, cfg.CAFile)
	}
	if cfg.Pin != "" {
		// Ключ закреплён и имя совпало. Так подключается самоподписанный
		// сертификат на машине, где его нет в системном хранилище.
		return nil
	}
	opts := x509.VerifyOptions{DNSName: cfg.SNI, Intermediates: intermediates(state.PeerCertificates)}
	if _, err := leaf.Verify(opts); err != nil {
		return fmt.Errorf("сертификат сервера не доверен системой: %w", err)
	}
	return nil
}

func verifyPool(leaf *x509.Certificate, chain []*x509.Certificate, sni, caFile string) error {
	pemBytes, err := os.ReadFile(caFile)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return errors.New("в ca_file нет сертификатов")
	}
	opts := x509.VerifyOptions{
		DNSName:       sni,
		Roots:         pool,
		Intermediates: intermediates(chain),
	}
	_, err = leaf.Verify(opts)
	return err
}

func intermediates(chain []*x509.Certificate) *x509.CertPool {
	pool := x509.NewCertPool()
	for _, c := range chain[1:] {
		pool.AddCert(c)
	}
	return pool
}

// ServerTLS собирает конфигурацию TLS сервера. Снаружи это обычный HTTPS.
func ServerTLS(certFile, keyFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	}, nil
}
