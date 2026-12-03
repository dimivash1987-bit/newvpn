//go:build darwin

package tun

/*
#cgo LDFLAGS: -framework Security
#include <Security/Authorization.h>
#include <dispatch/dispatch.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>

static OSStatus newvpnAuthProbe(void) {
	AuthorizationRef auth = NULL;
	OSStatus st = AuthorizationCreate(NULL, kAuthorizationEmptyEnvironment, kAuthorizationFlagDefaults, &auth);
	if (st == 0 && auth != NULL) {
		AuthorizationFree(auth, kAuthorizationFlagDefaults);
	}
	return st;
}

static OSStatus newvpnExecAdmin(AuthorizationRef auth, const char *path, char **args, FILE **pipe) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
	return AuthorizationExecuteWithPrivileges(auth, path, kAuthorizationFlagDefaults, args, pipe);
#pragma clang diagnostic pop
}

struct newvpnExecCtx {
	AuthorizationRef auth;
	const char *path;
	char **args;
	FILE **pipe;
	OSStatus st;
};

static void newvpnExecThunk(void *ctx) {
	struct newvpnExecCtx *a = ctx;
	a->st = newvpnExecAdmin(a->auth, a->path, a->args, a->pipe);
}

static OSStatus newvpnExecAdminMain(AuthorizationRef auth, const char *path, char **args, FILE **pipe) {
	if (pthread_main_np()) {
		return newvpnExecAdmin(auth, path, args, pipe);
	}
	struct newvpnExecCtx ctx;
	ctx.auth = auth;
	ctx.path = path;
	ctx.args = args;
	ctx.pipe = pipe;
	ctx.st = 0;
	dispatch_sync_f(dispatch_get_main_queue(), &ctx, newvpnExecThunk);
	return ctx.st;
}
*/
import "C"

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/unix"
)

var utunName = regexp.MustCompile(`^utun[0-9]+$`)

var (
	adminMu   sync.Mutex
	adminAuth C.AuthorizationRef
)

// Helper выполняет служебный запуск с правами администратора.
func Helper(args []string) (int, bool) {
	if len(args) == 0 {
		return 0, false
	}
	switch args[0] {
	case "-tun-up":
		return helperUp(args[1:]), true
	case "-tun-down":
		return helperDown(args[1:]), true
	default:
		return 0, false
	}
}

// OpenElevated создаёт utun и назначает маршруты.
// Обычному пользователю macOS система показывает запрос пароля администратора:
// без него создание интерфейса заканчивается ошибкой «operation not permitted».
func OpenElevated(localCIDR, peer string, mtu int, serverIPs []net.IP) (*Device, func(), error) {
	local, err := hostIP(localCIDR)
	if err != nil {
		return nil, nil, err
	}
	peerIP, err := hostIP(peer)
	if err != nil {
		return nil, nil, err
	}
	if net.ParseIP(local).To4() == nil || net.ParseIP(peerIP).To4() == nil {
		return nil, nil, errors.New("для TUN нужен адрес IPv4")
	}
	if mtu <= 0 {
		mtu = 1280
	}
	var ips []string
	for _, ip := range serverIPs {
		if v4 := ip.To4(); v4 != nil {
			ips = append(ips, v4.String())
		}
	}
	if os.Geteuid() == 0 {
		return openAsRoot(local, peerIP, mtu, ips)
	}
	gw, err := darwinGateway()
	if err != nil {
		return nil, nil, err
	}
	dir, err := os.MkdirTemp("", "newvpn-tun")
	if err != nil {
		return nil, nil, err
	}
	defer os.RemoveAll(dir)
	sockPath := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, nil, err
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		return nil, nil, err
	}
	type got struct {
		dev *Device
		err error
	}
	ch := make(chan got, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			ch <- got{err: err}
			return
		}
		defer conn.Close()
		dev, err := recvDevice(conn.(*net.UnixConn))
		ch <- got{dev: dev, err: err}
	}()

	exe, err := os.Executable()
	if err != nil {
		_ = ln.Close()
		return nil, nil, err
	}
	args := []string{"-tun-up", sockPath, local, peerIP, strconv.Itoa(mtu), gw}
	args = append(args, ips...)
	out, callErr := execAsAdmin(exe, args)
	_ = ln.Close()
	g := <-ch
	if callErr != nil {
		if g.dev != nil {
			_ = g.dev.Close()
		}
		return nil, nil, callErr
	}
	if msg, ok := strings.CutPrefix(strings.TrimSpace(out), "ERR "); ok {
		if g.dev != nil {
			_ = g.dev.Close()
		}
		return nil, nil, errors.New(msg)
	}
	if g.err != nil || g.dev == nil {
		if g.dev != nil {
			_ = g.dev.Close()
		}
		if g.err != nil {
			return nil, nil, g.err
		}
		return nil, nil, errors.New("интерфейс TUN не получен")
	}
	ifname := g.dev.Name()
	cleanup := func() {
		down := []string{"-tun-down", ifname, gw}
		down = append(down, ips...)
		out, err := execAsAdmin(exe, down)
		if err != nil {
			fmt.Fprintf(os.Stderr, "снятие маршрутов TUN: %v\n", err)
			return
		}
		if msg, ok := strings.CutPrefix(strings.TrimSpace(out), "ERR "); ok {
			fmt.Fprintf(os.Stderr, "снятие маршрутов TUN: %s\n", msg)
		}
	}
	return g.dev, cleanup, nil
}

func openAsRoot(local, peer string, mtu int, ips []string) (*Device, func(), error) {
	gw, err := darwinGateway()
	if err != nil {
		return nil, nil, err
	}
	dev, err := Open("")
	if err != nil {
		return nil, nil, err
	}
	if err := run("ifconfig", dev.Name(), "inet", local, peer, "mtu", strconv.Itoa(mtu), "up"); err != nil {
		_ = dev.Close()
		return nil, nil, err
	}
	add, del := routeLists(dev.Name(), gw, ips)
	for i, cmd := range add {
		if err := run(cmd...); err != nil {
			for j := i - 1; j >= 0; j-- {
				_ = run(delCmd(add[j])...)
			}
			_ = dev.Close()
			return nil, nil, err
		}
	}
	return dev, func() {
		for _, cmd := range del {
			_ = run(cmd...)
		}
	}, nil
}

func helperUp(args []string) int {
	if os.Geteuid() != 0 {
		return fail("нужны права администратора")
	}
	if len(args) < 5 {
		return fail("не хватает аргументов")
	}
	sock, local, peer, mtuStr, gw := args[0], args[1], args[2], args[3], args[4]
	servers := args[5:]
	mtu, err := strconv.Atoi(mtuStr)
	if err != nil || mtu < 576 || mtu > 65535 || !filepath.IsAbs(sock) || !validIPv4(local) || !validIPv4(peer) || !validIPv4(gw) {
		return fail("некорректные параметры TUN")
	}
	for _, ip := range servers {
		if !validIPv4(ip) {
			return fail("некорректный адрес сервера")
		}
	}
	dev, err := Open("")
	if err != nil {
		return fail("не удалось создать интерфейс: " + err.Error())
	}
	if err := run("ifconfig", dev.Name(), "inet", local, peer, "mtu", mtuStr, "up"); err != nil {
		_ = dev.Close()
		return fail(err.Error())
	}
	add, _ := routeLists(dev.Name(), gw, servers)
	for i, cmd := range add {
		if err := run(cmd...); err != nil {
			for j := i - 1; j >= 0; j-- {
				_ = run(delCmd(add[j])...)
			}
			_ = dev.Close()
			return fail(err.Error())
		}
	}
	conn, err := net.Dial("unix", sock)
	if err != nil {
		for i := len(add) - 1; i >= 0; i-- {
			_ = run(delCmd(add[i])...)
		}
		_ = dev.Close()
		return fail(err.Error())
	}
	err = sendFD(conn.(*net.UnixConn), int(dev.f.Fd()), dev.Name())
	_ = conn.Close()
	if err != nil {
		for i := len(add) - 1; i >= 0; i-- {
			_ = run(delCmd(add[i])...)
		}
		_ = dev.Close()
		return fail(err.Error())
	}
	_ = dev.Close()
	fmt.Fprintln(os.Stdout, "OK")
	return 0
}

func helperDown(args []string) int {
	if os.Geteuid() != 0 {
		return fail("нужны права администратора")
	}
	if len(args) < 2 || !utunName.MatchString(args[0]) || !validIPv4(args[1]) {
		return fail("некорректные параметры TUN")
	}
	for _, ip := range args[2:] {
		if !validIPv4(ip) {
			return fail("некорректный адрес сервера")
		}
	}
	_, del := routeLists(args[0], args[1], args[2:])
	for _, cmd := range del {
		_ = run(cmd...)
	}
	fmt.Fprintln(os.Stdout, "OK")
	return 0
}

func delCmd(add []string) []string {
	if len(add) >= 2 && add[0] == "route" && add[1] == "add" {
		return append([]string{"route", "delete"}, add[2:]...)
	}
	return nil
}

func fail(msg string) int {
	fmt.Fprintf(os.Stdout, "ERR %s\n", msg)
	return 1
}

func validIPv4(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && ip.To4() != nil
}

func sendFD(conn *net.UnixConn, fd int, name string) error {
	file, err := conn.File()
	if err != nil {
		return err
	}
	defer file.Close()
	return unix.Sendmsg(int(file.Fd()), []byte(name), unix.UnixRights(fd), nil, 0)
}

func recvDevice(conn *net.UnixConn) (*Device, error) {
	file, err := conn.File()
	if err != nil {
		return nil, err
	}
	defer file.Close()
	buf := make([]byte, 64)
	oob := make([]byte, unix.CmsgSpace(4))
	n, oobn, _, _, err := unix.Recvmsg(int(file.Fd()), buf, oob, 0)
	if err != nil {
		return nil, err
	}
	if n == 0 || oobn == 0 {
		return nil, errors.New("интерфейс TUN не получен")
	}
	scms, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return nil, err
	}
	fd := -1
	for _, scm := range scms {
		scm := scm
		fds, err := unix.ParseUnixRights(&scm)
		if err == nil && len(fds) > 0 {
			fd = fds[0]
			break
		}
	}
	if fd < 0 {
		return nil, errors.New("интерфейс TUN не получен")
	}
	unix.CloseOnExec(fd)
	name := string(buf[:n])
	if !utunName.MatchString(name) {
		_ = unix.Close(fd)
		return nil, errors.New("получено неожиданное имя интерфейса")
	}
	return &Device{f: os.NewFile(uintptr(fd), name), name: name, hdr: true}, nil
}

func execAsAdmin(path string, args []string) (string, error) {
	adminMu.Lock()
	defer adminMu.Unlock()
	if adminAuth == nil {
		var auth C.AuthorizationRef
		st := C.AuthorizationCreate(nil, nil, C.kAuthorizationFlagDefaults, &auth)
		if st != 0 || auth == nil {
			return "", authStatus(st)
		}
		adminAuth = auth
	}
	cpath := C.CString(path)
	defer C.free(unsafe.Pointer(cpath))
	cargs := make([]*C.char, len(args)+1)
	for i, arg := range args {
		cargs[i] = C.CString(arg)
	}
	defer func() {
		for _, p := range cargs {
			if p != nil {
				C.free(unsafe.Pointer(p))
			}
		}
	}()
	var pipe *C.FILE
	st := C.newvpnExecAdminMain(adminAuth, cpath, (**C.char)(unsafe.Pointer(&cargs[0])), &pipe)
	if st != 0 {
		return "", authStatus(st)
	}
	return readPipe(pipe), nil
}

func authStatus(st C.OSStatus) error {
	switch st {
	case 0:
		return nil
	case C.errAuthorizationCanceled:
		return errors.New("запрос прав администратора отменён")
	case C.errAuthorizationDenied:
		return errors.New("в правах администратора отказано")
	case C.errAuthorizationInteractionNotAllowed:
		return errors.New("нельзя показать запрос пароля")
	default:
		return fmt.Errorf("запрос прав администратора отклонён (%d)", int32(st))
	}
}

func readPipe(f *C.FILE) string {
	if f == nil {
		return ""
	}
	defer C.fclose(f)
	buf := make([]byte, 512)
	var b strings.Builder
	for {
		n := C.fread(unsafe.Pointer(&buf[0]), 1, C.size_t(len(buf)), f)
		if n == 0 {
			break
		}
		b.Write(buf[:int(n)])
	}
	return strings.TrimSpace(b.String())
}

func authProbe() error {
	return authStatus(C.newvpnAuthProbe())
}
