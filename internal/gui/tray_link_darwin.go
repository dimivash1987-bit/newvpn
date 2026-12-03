//go:build darwin

package gui

/*
#cgo LDFLAGS: -framework AppKit -framework ServiceManagement

#include <stdlib.h>

void trayInstall(void);
void trayUpdate(const char *status, int state);
void traySetAccessory(int accessory);
*/
import "C"
import "unsafe"

func startTray() { C.trayInstall() }

func updateTray(status string, state int) {
	c := C.CString(status)
	defer C.free(unsafe.Pointer(c))
	C.trayUpdate(c, C.int(state))
}

func setAppAccessory(accessory bool) {
	if accessory {
		C.traySetAccessory(1)
		return
	}
	C.traySetAccessory(0)
}
