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
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"
)

var utunName = regexp.MustCompile(`^utun[0-9]+$`)

var (
	adminMu   sync.Mutex
	adminAuth C.AuthorizationRef
)

// NeedsElevation сообщает, что TUN потребует запрос прав администратора.
func NeedsElevation() bool {
	return os.Geteuid() != 0
}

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
	exe, err := os.Executable()
	if err != nil {
		_ = ln.Close()
		return nil, nil, err
	}
	args := []string{"-tun-up", sockPath, local, peerIP, strconv.Itoa(mtu)}
	args = append(args, ips...)
	// Помощник остаётся живым и сам читает utun. Дескриптор интерфейса нельзя
	// отдать обычному процессу: macOS создаёт его только у администратора.
	type adminResult struct {
		out string
		err error
	}
	done := make(chan adminResult, 1)
	go func() {
		out, err := execAsAdmin(exe, args)
		done <- adminResult{out, err}
	}()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		accepted <- c
	}()
	var conn net.Conn
	select {
	case conn = <-accepted:
	case r := <-done:
		_ = ln.Close()
		return nil, nil, adminFailure(r.out, r.err)
	}
	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	if err != nil {
		_ = conn.Close()
		_ = ln.Close()
		r := <-done
		if r.err != nil || strings.TrimSpace(r.out) != "" {
			return nil, nil, adminFailure(r.out, r.err)
		}
		return nil, nil, err
	}
	name := strings.TrimSpace(strings.TrimPrefix(line, "OK "))
	if !strings.HasPrefix(line, "OK ") || !utunName.MatchString(name) {
		_ = conn.Close()
		_ = ln.Close()
		r := <-done
		return nil, nil, adminFailure(r.out, r.err)
	}
	_ = ln.Close()
	dev := newFramedDevice(name, conn, br)
	return dev, func() {
		// Закрытие сокета будит помощника. Пока он не выйдет, utun и маршруты
		// ещё его: новое подключение получило бы тот же адрес и тихий туннель.
		_ = dev.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	}, nil
}

func adminFailure(out string, err error) error {
	if msg, ok := strings.CutPrefix(strings.TrimSpace(out), "ERR "); ok && msg != "" {
		return errors.New(msg)
	}
	if err != nil {
		return err
	}
	if text := strings.TrimSpace(out); text != "" {
		return errors.New(text)
	}
	return errors.New("не удалось поднять TUN")
}

func openAsRoot(local, peer string, mtu int, ips []string) (*Device, func(), error) {
	releaseClientRoutes(ips)
	releaseTunnelAddress(local, peer)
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
		if err := runRoute(cmd); err != nil {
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
	if len(args) < 4 {
		return fail("не хватает аргументов")
	}
	sock, local, peer, mtuStr := args[0], args[1], args[2], args[3]
	servers := args[4:]
	mtu, err := strconv.Atoi(mtuStr)
	if err != nil || mtu < 576 || mtu > 65535 || !filepath.IsAbs(sock) || !validIPv4(local) || !validIPv4(peer) {
		return fail("некорректные параметры TUN")
	}
	for _, ip := range servers {
		if !validIPv4(ip) {
			return fail("некорректный адрес сервера")
		}
	}
	// Шлюз читаем после снятия старых маршрутов. Иначе route get default
	// может вернуть сам utun, и трафик до сервера завернётся в туннель.
	releaseClientRoutes(servers)
	releaseTunnelAddress(local, peer)
	gw, err := darwinGateway()
	if err != nil {
		return fail(err.Error())
	}
	dev, err := Open("")
	if err != nil {
		return fail("не удалось создать интерфейс: " + err.Error())
	}
	if err := run("ifconfig", dev.Name(), "inet", local, peer, "mtu", mtuStr, "up"); err != nil {
		_ = dev.Close()
		return fail(err.Error())
	}
	add, del := routeLists(dev.Name(), gw, servers)
	for i, cmd := range add {
		if err := runRoute(cmd); err != nil {
			for j := i - 1; j >= 0; j-- {
				_ = run(delCmd(add[j])...)
			}
			_ = dev.Close()
			return fail(err.Error())
		}
	}
	conn, err := net.Dial("unix", sock)
	if err != nil {
		for _, cmd := range del {
			_ = run(cmd...)
		}
		_ = dev.Close()
		return fail(err.Error())
	}
	if _, err := fmt.Fprintf(conn, "OK %s\n", dev.Name()); err != nil {
		_ = conn.Close()
		for _, cmd := range del {
			_ = run(cmd...)
		}
		_ = dev.Close()
		return fail(err.Error())
	}
	bridgeTun(dev, conn, func() {
		for _, cmd := range del {
			_ = run(cmd...)
		}
	})
	_ = dev.Close()
	return 0
}

func bridgeTun(dev *Device, conn net.Conn, onStop func()) {
	const tick = 200 * time.Millisecond
	var stopping atomic.Bool
	utunDone := make(chan struct{})
	sockDone := make(chan struct{})
	go func() {
		defer close(utunDone)
		buf := make([]byte, 64*1024)
		for !stopping.Load() {
			n, err := dev.PollPacket(buf, tick)
			if n > 0 {
				if _, werr := writePacketFrame(conn, buf[:n]); werr != nil {
					break
				}
			}
			if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
				break
			}
		}
		stopping.Store(true)
	}()
	go func() {
		defer close(sockDone)
		r := bufio.NewReader(conn)
		for {
			pkt := make([]byte, 64*1024)
			n, err := readPacketFrame(r, pkt)
			if err != nil {
				break
			}
			if _, err := dev.WritePacket(pkt[:n]); err != nil {
				break
			}
		}
		stopping.Store(true)
	}()
	select {
	case <-sockDone:
		stopping.Store(true)
		select {
		case <-utunDone:
		case <-time.After(time.Second):
		}
	case <-utunDone:
		stopping.Store(true)
		_ = conn.Close()
		<-sockDone
	}
	if onStop != nil {
		onStop()
	}
	_ = conn.Close()
	_ = dev.Close()
}

func releaseClientRoutes(serverIPs []string) {
	for _, ip := range serverIPs {
		_ = run("route", "delete", "-host", ip)
	}
	_ = run("route", "delete", "-net", "0.0.0.0", "-netmask", "128.0.0.0")
	_ = run("route", "delete", "-net", "128.0.0.0", "-netmask", "128.0.0.0")
}

func releaseTunnelAddress(local, peer string) {
	out, err := exec.Command("ifconfig", "-l").Output()
	if err != nil {
		return
	}
	for _, name := range strings.Fields(string(out)) {
		if !utunName.MatchString(name) {
			continue
		}
		info, err := exec.Command("ifconfig", name).Output()
		if err != nil || !hasInet(string(info), local) {
			continue
		}
		_ = run("ifconfig", name, "inet", local, "delete")
		_ = run("ifconfig", name, "down")
	}
	if peer != "" {
		_ = run("route", "delete", "-host", peer)
	}
}

func hasInet(info, local string) bool {
	needle := "inet " + local
	i := strings.Index(info, needle)
	if i < 0 {
		return false
	}
	end := i + len(needle)
	if end >= len(info) {
		return true
	}
	switch info[end] {
	case ' ', '\n', '\t', '\r':
		return true
	default:
		return false
	}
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

func runRoute(cmd []string) error {
	err := run(cmd...)
	if err == nil || !strings.Contains(err.Error(), "File exists") {
		return err
	}
	_ = run(delCmd(cmd)...)
	return run(cmd...)
}

func delCmd(add []string) []string {
	if len(add) < 2 || add[0] != "route" || add[1] != "add" {
		return nil
	}
	spec := append([]string(nil), add[2:]...)
	for i := 0; i+1 < len(spec); i++ {
		if spec[i] == "-interface" {
			spec = append(spec[:i], spec[i+2:]...)
			break
		}
	}
	return append([]string{"route", "delete"}, spec...)
}

func fail(msg string) int {
	fmt.Fprintf(os.Stdout, "ERR %s\n", msg)
	return 1
}

func execAsAdmin(path string, args []string) (string, error) {
	adminMu.Lock()
	pipe, err := startAdmin(path, args)
	adminMu.Unlock()
	if err != nil {
		return "", err
	}
	// Дальше только ждём завершения помощника. Замок здесь нельзя держать:
	// иначе следующее подключение не сможет запросить права, пока старый utun жив.
	return readPipe(pipe), nil
}

func startAdmin(path string, args []string) (*C.FILE, error) {
	if adminAuth == nil {
		var auth C.AuthorizationRef
		st := C.AuthorizationCreate(nil, nil, C.kAuthorizationFlagDefaults, &auth)
		if st != 0 || auth == nil {
			return nil, authStatus(st)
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
		return nil, authStatus(st)
	}
	return pipe, nil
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
