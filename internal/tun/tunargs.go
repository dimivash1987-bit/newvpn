package tun

import (
	"errors"
	"net"
	"regexp"
	"strconv"
)

// Имя канала между приложением и процессом администратора. Чужое имя не принимается.
var pipeName = regexp.MustCompile(`^\\\\\.\\pipe\\newvpn-[0-9a-f]{16}$`)

type tunArgs struct {
	Pipe    string
	Local   string
	Peer    string
	MTU     int
	Servers []string
}

func parseTunArgs(args []string) (tunArgs, error) {
	if len(args) < 4 {
		return tunArgs{}, errors.New("не хватает аргументов")
	}
	mtu, err := strconv.Atoi(args[3])
	if err != nil || mtu < 576 || mtu > 65535 || !pipeName.MatchString(args[0]) || !validIPv4(args[1]) || !validIPv4(args[2]) {
		return tunArgs{}, errors.New("некорректные параметры TUN")
	}
	for _, ip := range args[4:] {
		if !validIPv4(ip) {
			return tunArgs{}, errors.New("некорректный адрес сервера")
		}
	}
	return tunArgs{
		Pipe:    args[0],
		Local:   args[1],
		Peer:    args[2],
		MTU:     mtu,
		Servers: append([]string(nil), args[4:]...),
	}, nil
}

func validIPv4(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && ip.To4() != nil
}
