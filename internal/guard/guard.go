// Проверки цели. Клиент уже аутентифицирован, но сервер не открывает
// соединения на собственные петлевые адреса: пароль не должен давать
// доступ к службам, которые слушают только localhost сервера.
package guard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"syscall"
	"time"

	"newvpn/internal/protocol"
)

// CodeError — ошибка открытия с кодом протокола.
type CodeError struct {
	Code byte
	Err  error
}

func (e *CodeError) Error() string {
	if e.Err != nil {
		return e.Err.Error()
	}
	return protocol.OpenError(e.Code).Error()
}

func (e *CodeError) Unwrap() error { return e.Err }

func (e *CodeError) OpenCode() byte { return e.Code }

func code(c byte, err error) error {
	return &CodeError{Code: c, Err: err}
}

// DialTCP подключается к host:port, если адрес не петлевой и не служебный.
func DialTCP(ctx context.Context, host string, port uint16) (net.Conn, error) {
	if host == "" || port == 0 {
		return nil, code(protocol.OpenErrDenied, errors.New("пустой адрес"))
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, code(protocol.OpenErrUnreachable, err)
	}
	var allowed []net.IP
	for _, ip := range ips {
		if blocked(ip.IP) {
			return nil, code(protocol.OpenErrDenied, fmt.Errorf("%s запрещён", ip.IP))
		}
		allowed = append(allowed, ip.IP)
	}
	if len(allowed) == 0 {
		return nil, code(protocol.OpenErrUnreachable, errors.New("нет адресов"))
	}
	var last error
	for _, ip := range allowed {
		d := net.Dialer{Timeout: 10 * time.Second}
		c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(int(port))))
		if err == nil {
			return c, nil
		}
		last = err
	}
	return nil, code(classify(last), last)
}

// Allowed сообщает, можно ли отправлять датаграмму на этот адрес.
func Allowed(host string) error {
	if host == "" {
		return code(protocol.OpenErrDenied, errors.New("пустой адрес"))
	}
	if ip := net.ParseIP(host); ip != nil && blocked(ip) {
		return code(protocol.OpenErrDenied, fmt.Errorf("%s запрещён", ip))
	}
	return nil
}

func blocked(ip net.IP) bool {
	return ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()
}

func classify(err error) byte {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return protocol.OpenErrTimeout
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return protocol.OpenErrRefused
	}
	return protocol.OpenErrUnreachable
}
