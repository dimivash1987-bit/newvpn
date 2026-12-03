//go:build !unix

package config

// DefaultServerPath — файл в текущем каталоге.
func DefaultServerPath() string { return "server.json" }
