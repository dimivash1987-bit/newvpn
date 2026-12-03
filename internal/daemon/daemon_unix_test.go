//go:build unix

package daemon

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestStatusTracksLiveProcess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "newvpn-server.pid")
	if err := writePID(path, os.Getpid()); err != nil {
		t.Fatal(err)
	}
	pid, ok := Status(path)
	if !ok || pid != os.Getpid() {
		t.Fatalf("pid %d ok %v", pid, ok)
	}
	if err := clearPID(path, os.Getpid()); err != nil {
		t.Fatal(err)
	}
	if _, ok := Status(path); ok {
		t.Fatal("файл pid остался")
	}
}

func TestStatusDropsDeadProcess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "newvpn-server.pid")
	if err := writePID(path, 1<<30); err != nil {
		t.Fatal(err)
	}
	if _, ok := Status(path); ok {
		t.Fatal("мёртвый pid признан живым")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("устаревший pid-файл не удалён")
	}
}

func TestStopTerminatesProcess(t *testing.T) {
	cmd := exec.Command("sleep", "30")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	path := filepath.Join(t.TempDir(), "newvpn-server.pid")
	if err := writePID(path, cmd.Process.Pid); err != nil {
		t.Fatal(err)
	}
	if err := Stop(path); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		cmd.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("процесс не завершился")
	}
}
