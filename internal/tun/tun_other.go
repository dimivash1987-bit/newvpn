//go:build !linux && !darwin

package tun

import "errors"

func Open(string) (*Device, error) {
	return nil, errors.New("TUN на этой системе не поддерживается")
}
