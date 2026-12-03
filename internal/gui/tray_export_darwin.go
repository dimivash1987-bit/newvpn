//go:build darwin

package gui

/*
#include <stdlib.h>

int traySetLogin(int enable);
const char *trayLoginError(void);
*/
import "C"
import "os"

var loginEnabled bool

//export trayOnConnect
func trayOnConnect() {
	if ui := bound(); ui != nil {
		go ui.connect()
	}
}

//export trayOnDisconnect
func trayOnDisconnect() {
	if ui := bound(); ui != nil {
		go ui.disconnect()
	}
}

//export trayOnSettings
func trayOnSettings() {
	if ui := bound(); ui != nil {
		go ui.openWindow()
	}
}

//export trayOnInstall
func trayOnInstall() {
	if ui := bound(); ui != nil {
		go ui.install()
	}
}

//export trayOnLogin
func trayOnLogin() {
	ui := bound()
	next := !loginEnabled
	enable := C.int(0)
	if next {
		enable = 1
	}
	if C.traySetLogin(enable) != 0 {
		if ui != nil {
			ui.setStatus(C.GoString(C.trayLoginError()))
		}
		return
	}
	loginEnabled = next
	if ui == nil {
		return
	}
	if loginEnabled {
		ui.setStatus("Запуск при входе включён")
		return
	}
	ui.setStatus("Запуск при входе выключен")
}

//export trayOnQuit
func trayOnQuit() {
	if ui := bound(); ui != nil {
		ui.disconnect()
	}
	os.Exit(0)
}
