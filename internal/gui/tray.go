//go:build darwin || windows

package gui

import "sync"

var (
	trayBind sync.Mutex
	boundUI  *formUI
)

func bindTray(ui *formUI) {
	trayBind.Lock()
	boundUI = ui
	trayBind.Unlock()
}

func bound() *formUI {
	trayBind.Lock()
	defer trayBind.Unlock()
	return boundUI
}
