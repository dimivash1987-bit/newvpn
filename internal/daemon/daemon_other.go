//go:build !unix

package daemon

import "errors"

func Start(exe string, args []string, logPath, pidPath string) (int, error) {
	return 0, errors.New("фоновый запуск доступен на Linux")
}

func Stop(pidPath string) error {
	return errors.New("фоновый запуск доступен на Linux")
}

func Status(pidPath string) (int, bool) { return 0, false }

func WriteOwnPID() {}

func ClearOwnPID() {}
