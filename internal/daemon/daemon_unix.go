//go:build unix

package daemon

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
)

// Start запускает exe отдельным сеансом. Родитель не ждёт завершения сервера.
func Start(exe string, args []string, logPath, pidPath string) (int, error) {
	if pid, ok := Status(pidPath); ok {
		return pid, fmt.Errorf("сервер уже запущен, pid %d", pid)
	}
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return 0, err
	}
	cmd := exec.Command(exe, args...)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.Stdin = nil
	cmd.Env = append(os.Environ(), pidEnv+"="+pidPath)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		logFile.Close()
		return 0, err
	}
	logFile.Close()
	pid := cmd.Process.Pid
	if err := writePID(pidPath, pid); err != nil {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		return 0, err
	}
	go cmd.Wait()
	return pid, nil
}

// Stop посылает SIGTERM процессу из pid-файла.
func Stop(pidPath string) error {
	pid, ok := Status(pidPath)
	if !ok {
		return errors.New("фоновый сервер не запущен")
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	if err := proc.Signal(syscall.SIGTERM); err != nil {
		return err
	}
	return nil
}

// Status сообщает pid, если процесс из файла ещё жив.
func Status(pidPath string) (int, bool) {
	data, err := os.ReadFile(pidPath)
	if err != nil {
		return 0, false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		os.Remove(pidPath)
		return 0, false
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		os.Remove(pidPath)
		return 0, false
	}
	err = proc.Signal(syscall.Signal(0))
	if err == nil || errors.Is(err, syscall.EPERM) {
		return pid, true
	}
	os.Remove(pidPath)
	return 0, false
}

// WriteOwnPID записывает pid текущего процесса, если его запустили в фоне.
func WriteOwnPID() {
	path := os.Getenv(pidEnv)
	if path == "" {
		return
	}
	_ = writePID(path, os.Getpid())
}

// ClearOwnPID удаляет pid-файл, если в нём записан этот процесс.
func ClearOwnPID() {
	path := os.Getenv(pidEnv)
	if path == "" {
		return
	}
	_ = clearPID(path, os.Getpid())
}

func writePID(path string, pid int) error {
	return os.WriteFile(path, []byte(strconv.Itoa(pid)+"\n"), 0o644)
}

func clearPID(path string, pid int) error {
	got, ok := Status(path)
	if ok && got != pid {
		return nil
	}
	return os.Remove(path)
}
