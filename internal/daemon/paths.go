package daemon

import "path/filepath"

// Имя переменной, по которой дочерний процесс узнаёт файл pid.
const pidEnv = "NEWVPN_PIDFILE"

// Paths — журнал и pid рядом с файлом настроек.
func Paths(configPath string) (logPath, pidPath string) {
	dir := filepath.Dir(configPath)
	return filepath.Join(dir, "newvpn-server.log"), filepath.Join(dir, "newvpn-server.pid")
}
