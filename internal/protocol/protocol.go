// Протокол newvpn передаётся только внутри обычного TLS.
// Снаружи соединение выглядит как HTTPS к серверу оператора:
// стандартное рукопожатие TLS, сертификат его домена, порт 443.
// Без верного пароля сервер отвечает обычной веб-страницей.
package protocol

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
)

const Version byte = 1

const (
	ModeProxy byte = 1
	ModeTUN   byte = 2
)

const (
	StatusOK             byte = 0
	StatusBadVersion     byte = 1
	StatusTunBusy        byte = 2
	StatusTunUnavailable byte = 3
)

const (
	FrameData     byte = 1
	FrameOpen     byte = 2
	FrameOpenOK   byte = 3
	FrameOpenErr  byte = 4
	FrameClose    byte = 5
	FramePing     byte = 6
	FramePong     byte = 7
	FramePacket   byte = 8
	FrameDatagram byte = 9
)

const FlagFIN byte = 0x01

const (
	OpenOK             byte = 0
	OpenErrGeneral     byte = 1
	OpenErrUnreachable byte = 2
	OpenErrRefused     byte = 3
	OpenErrTimeout     byte = 4
	OpenErrDenied      byte = 5
)

const (
	MaxPayload  = 32 * 1024
	MaxHelloPad = 512
	helloBytes  = 64
)

// Frame — один кадр внутри уже установленного TLS.
type Frame struct {
	Type     byte
	Flags    byte
	StreamID uint32
	Payload  []byte
}

// Key получает ключ аутентификации из общего пароля.
func Key(password string) []byte {
	sum := sha256.Sum256([]byte("newvpn-v1\x00" + password))
	return sum[:]
}

// AuthMAC доказывает знание пароля, не передавая его по каналу.
func AuthMAC(key, nonce []byte) []byte {
	m := hmac.New(sha256.New, key)
	_, _ = m.Write([]byte("newvpn-auth-v1"))
	_, _ = m.Write(nonce)
	return m.Sum(nil)
}

// ValidHello проверяет первые 64 байта приветствия.
func ValidHello(head, key []byte) bool {
	if len(head) != helloBytes || len(key) == 0 {
		return false
	}
	mac := AuthMAC(key, head[:32])
	return hmac.Equal(mac, head[32:64])
}

// WriteHello отправляет приветствие клиента.
func WriteHello(w io.Writer, key []byte, mode byte) error {
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	padN := randInt(128)
	buf := make([]byte, helloBytes+4+padN)
	copy(buf[:32], nonce[:])
	copy(buf[32:64], AuthMAC(key, nonce[:]))
	buf[64] = Version
	buf[65] = mode
	binary.BigEndian.PutUint16(buf[66:68], uint16(padN))
	if padN > 0 {
		if _, err := rand.Read(buf[68:]); err != nil {
			return err
		}
	}
	_, err := w.Write(buf)
	return err
}

// ReadHelloTail читает хвост приветствия после успешной проверки MAC.
func ReadHelloTail(r io.Reader) (byte, error) {
	var tail [4]byte
	if _, err := io.ReadFull(r, tail[:]); err != nil {
		return 0, err
	}
	if tail[0] != Version {
		return 0, fmt.Errorf("версия протокола %d не поддерживается", tail[0])
	}
	padN := binary.BigEndian.Uint16(tail[2:4])
	if padN > MaxHelloPad {
		return 0, errors.New("слишком большой отступ в приветствии")
	}
	if padN > 0 {
		if _, err := io.CopyN(io.Discard, r, int64(padN)); err != nil {
			return 0, err
		}
	}
	switch tail[1] {
	case ModeProxy, ModeTUN:
		return tail[1], nil
	default:
		return 0, errors.New("неизвестный режим")
	}
}

// Offer — параметры, которые сервер сообщает клиенту после проверки пароля.
type Offer struct {
	Tun *TunOffer `json:"tun,omitempty"`
}

// TunOffer — адрес клиента в туннеле. Его задаёт сервер, не пользователь.
type TunOffer struct {
	Address string `json:"address"`
	Peer    string `json:"peer"`
	MTU     int    `json:"mtu"`
}

// WriteWelcome отвечает на приветствие и передаёт параметры сессии.
func WriteWelcome(w io.Writer, status byte, offer Offer) error {
	payload, err := json.Marshal(offer)
	if err != nil {
		return err
	}
	if len(payload) > 4096 {
		return errors.New("слишком большой ответ сервера")
	}
	padN := randInt(64)
	buf := make([]byte, 3+padN+2+len(payload))
	buf[0] = status
	binary.BigEndian.PutUint16(buf[1:3], uint16(padN))
	if padN > 0 {
		if _, err := rand.Read(buf[3 : 3+padN]); err != nil {
			return err
		}
	}
	binary.BigEndian.PutUint16(buf[3+padN:], uint16(len(payload)))
	copy(buf[5+padN:], payload)
	_, err = w.Write(buf)
	return err
}

// ReadWelcome читает ответ сервера и параметры сессии.
func ReadWelcome(r io.Reader) (byte, Offer, error) {
	var hdr [3]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, Offer{}, err
	}
	padN := binary.BigEndian.Uint16(hdr[1:3])
	if padN > MaxHelloPad {
		return 0, Offer{}, errors.New("слишком большой отступ в ответе")
	}
	if padN > 0 {
		if _, err := io.CopyN(io.Discard, r, int64(padN)); err != nil {
			return 0, Offer{}, err
		}
	}
	var ln [2]byte
	if _, err := io.ReadFull(r, ln[:]); err != nil {
		return 0, Offer{}, err
	}
	n := int(binary.BigEndian.Uint16(ln[:]))
	if n > 4096 {
		return 0, Offer{}, errors.New("слишком большой ответ сервера")
	}
	payload := make([]byte, n)
	if n > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0, Offer{}, err
		}
	}
	var offer Offer
	if n > 0 {
		if err := json.Unmarshal(payload, &offer); err != nil {
			return 0, Offer{}, fmt.Errorf("параметры сервера: %w", err)
		}
	}
	return hdr[0], offer, nil
}

// WriteFrame записывает один кадр. Размер слегка меняется за счёт отступа,
// чтобы длина TLS-записей не была постоянной.
func WriteFrame(w io.Writer, f Frame) error {
	if len(f.Payload) > MaxPayload {
		return fmt.Errorf("кадр больше %d байт", MaxPayload)
	}
	padN := randInt(64)
	buf := make([]byte, 8+len(f.Payload)+1+padN)
	buf[0] = f.Type
	buf[1] = f.Flags
	binary.BigEndian.PutUint32(buf[2:6], f.StreamID)
	binary.BigEndian.PutUint16(buf[6:8], uint16(len(f.Payload)))
	copy(buf[8:], f.Payload)
	buf[8+len(f.Payload)] = byte(padN)
	if padN > 0 {
		if _, err := rand.Read(buf[9+len(f.Payload):]); err != nil {
			return err
		}
	}
	_, err := w.Write(buf)
	return err
}

// ReadFrame читает один кадр.
func ReadFrame(r io.Reader) (Frame, error) {
	var hdr [8]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return Frame{}, err
	}
	n := int(binary.BigEndian.Uint16(hdr[6:8]))
	if n > MaxPayload {
		return Frame{}, fmt.Errorf("кадр больше %d байт", MaxPayload)
	}
	payload := make([]byte, n)
	if n > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			return Frame{}, err
		}
	}
	var padLen [1]byte
	if _, err := io.ReadFull(r, padLen[:]); err != nil {
		return Frame{}, err
	}
	if padLen[0] > 0 {
		if _, err := io.CopyN(io.Discard, r, int64(padLen[0])); err != nil {
			return Frame{}, err
		}
	}
	return Frame{
		Type:     hdr[0],
		Flags:    hdr[1],
		StreamID: binary.BigEndian.Uint32(hdr[2:6]),
		Payload:  payload,
	}, nil
}

// EncodeAddr кодирует адрес в формате SOCKS5.
func EncodeAddr(host string, port uint16) ([]byte, error) {
	if host == "" {
		return nil, errors.New("пустой адрес")
	}
	var body []byte
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			body = append([]byte{0x01}, v4...)
		} else {
			body = append([]byte{0x04}, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return nil, errors.New("слишком длинное имя")
		}
		body = append([]byte{0x03, byte(len(host))}, host...)
	}
	out := make([]byte, len(body)+2)
	copy(out, body)
	binary.BigEndian.PutUint16(out[len(body):], port)
	return out, nil
}

// DecodeAddr разбирает адрес. n — сколько байт заняла запись.
func DecodeAddr(b []byte) (host string, port uint16, n int, err error) {
	if len(b) < 1 {
		return "", 0, 0, io.ErrShortBuffer
	}
	switch b[0] {
	case 0x01:
		if len(b) < 7 {
			return "", 0, 0, io.ErrShortBuffer
		}
		return net.IP(b[1:5]).String(), binary.BigEndian.Uint16(b[5:7]), 7, nil
	case 0x04:
		if len(b) < 19 {
			return "", 0, 0, io.ErrShortBuffer
		}
		return net.IP(b[1:17]).String(), binary.BigEndian.Uint16(b[17:19]), 19, nil
	case 0x03:
		if len(b) < 2 {
			return "", 0, 0, io.ErrShortBuffer
		}
		ln := int(b[1])
		if len(b) < 2+ln+2 {
			return "", 0, 0, io.ErrShortBuffer
		}
		return string(b[2 : 2+ln]), binary.BigEndian.Uint16(b[2+ln : 2+ln+2]), 2 + ln + 2, nil
	default:
		return "", 0, 0, errors.New("неизвестный тип адреса")
	}
}

// OpenError переводит код ошибки открытия потока в текст.
func OpenError(code byte) error {
	switch code {
	case OpenErrUnreachable:
		return errors.New("адрес недоступен")
	case OpenErrRefused:
		return errors.New("соединение отклонено")
	case OpenErrTimeout:
		return errors.New("истекло время ожидания")
	case OpenErrDenied:
		return errors.New("адрес запрещён")
	default:
		return errors.New("не удалось открыть соединение")
	}
}

func randInt(max int) int {
	if max <= 0 {
		return 0
	}
	var b [1]byte
	_, _ = rand.Read(b[:])
	return int(b[0]) % (max + 1)
}
