//go:build unix

package config

import "os"

// DefaultServerPath — /etc/newvpn/server.json у администратора, иначе файл в текущем каталоге.
func DefaultServerPath() string {
	if os.Geteuid() == 0 {
		return "/etc/newvpn/server.json"
	}
	return "server.json"
}
