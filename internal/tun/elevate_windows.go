//go:build windows

package tun

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"
)

var interfaceName = regexp.MustCompile(`^newvpn-[0-9a-f]{8}$`)

// Размер SHELLEXECUTEINFOW на 64-битной Windows. Несовпадение ломает запрос UAC.
var _ = map[bool]struct{}{false: {}, unsafe.Sizeof(shellExecuteInfoW{}) == 112: {}}

type shellExecuteInfoW struct {
	cbSize         uint32
	fMask          uint32
	hwnd           uintptr
	lpVerb         *uint16
	lpFile         *uint16
	lpParameters   *uint16
	lpDirectory    *uint16
	nShow          int32
	hInstApp       uintptr
	lpIDList       uintptr
	lpClass        *uint16
	hkeyClass      uintptr
	dwHotKey       uint32
	hIconOrMonitor uintptr
	hProcess       windows.Handle
}

var (
	modShell32                          = windows.NewLazySystemDLL("shell32.dll")
	procShellExecuteExW                 = modShell32.NewProc("ShellExecuteExW")
	modUser32                           = windows.NewLazySystemDLL("user32.dll")
	procShowWindow                      = modUser32.NewProc("ShowWindow")
	procGetConsoleWindow                = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetConsoleWindow")
	modIPHlp                            = windows.NewLazySystemDLL("iphlpapi.dll")
	procInitializeIpForwardEntry        = modIPHlp.NewProc("InitializeIpForwardEntry")
	procCreateIpForwardEntry2           = modIPHlp.NewProc("CreateIpForwardEntry2")
	procDeleteIpForwardEntry2           = modIPHlp.NewProc("DeleteIpForwardEntry2")
	procConvertInterfaceLuidToIndex     = modIPHlp.NewProc("ConvertInterfaceLuidToIndex")
	procInitializeIpInterfaceEntry      = modIPHlp.NewProc("InitializeIpInterfaceEntry")
	procSetIpInterfaceEntry             = modIPHlp.NewProc("SetIpInterfaceEntry")
	procInitializeUnicastIpAddressEntry = modIPHlp.NewProc("InitializeUnicastIpAddressEntry")
	procCreateUnicastIpAddressEntry     = modIPHlp.NewProc("CreateUnicastIpAddressEntry")
)

const seeMaskNoCloseProcess = 0x00000040

// NeedsElevation сообщает, что для TUN Windows покажет запрос UAC.
func NeedsElevation() bool {
	return !isElevated()
}

func isElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// Helper выполняет служебный запуск с правами администратора.
func Helper(args []string) (int, bool) {
	if len(args) == 0 {
		return 0, false
	}
	switch args[0] {
	case "-tun-up":
		hideConsole()
		if err := serveTun(args[1:]); err != nil {
			fmt.Fprintf(os.Stderr, "ERR %s\n", oneLine(err))
			return 1, true
		}
		return 0, true
	case "-tun-down":
		return 0, true
	default:
		return 0, false
	}
}

// OpenElevated создаёт интерфейс Wintun и назначает маршруты.
// Обычному пользователю Windows показывает запрос UAC: интерфейс может
// держать только процесс администратора, поэтому он остаётся живым и
// передаёт пакеты приложению.
func OpenElevated(localCIDR, peer string, mtu int, serverIPs []net.IP) (*Device, func(), error) {
	local, err := hostOnly(localCIDR)
	if err != nil {
		return nil, nil, err
	}
	peerIP, err := hostOnly(peer)
	if err != nil {
		return nil, nil, err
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
	pipeName := `\\.\pipe\newvpn-` + randomHex(8)
	handle, err := createPipe(pipeName)
	if err != nil {
		return nil, nil, err
	}
	args := []string{pipeName, local, peerIP, fmt.Sprintf("%d", mtu)}
	args = append(args, ips...)

	accepted := make(chan *pipeIO, 1)
	go func() {
		conn, err := waitPipe(handle)
		if err == nil {
			accepted <- conn
		}
	}()

	exited := make(chan struct{})
	var proc windows.Handle
	if isElevated() {
		go func() {
			_ = serveTun(args)
			close(exited)
		}()
	} else {
		exe, err := os.Executable()
		if err != nil {
			_ = windows.CloseHandle(handle)
			return nil, nil, err
		}
		proc, err = runElevated(exe, append([]string{"-tun-up"}, args...))
		if err != nil {
			_ = windows.CloseHandle(handle)
			return nil, nil, err
		}
		go func() {
			_, _ = windows.WaitForSingleObject(proc, windows.INFINITE)
			close(exited)
		}()
	}

	var conn *pipeIO
	select {
	case conn = <-accepted:
	case <-exited:
		select {
		case conn = <-accepted:
		default:
			_ = windows.CloseHandle(handle)
			if proc != 0 {
				_ = windows.CloseHandle(proc)
			}
			return nil, nil, errors.New("не удалось поднять TUN")
		}
	}

	line, err := readLine(conn)
	if err != nil {
		_ = conn.Close()
		if proc != 0 {
			_, _ = windows.WaitForSingleObject(proc, 3000)
			_ = windows.CloseHandle(proc)
		}
		return nil, nil, err
	}
	if msg, ok := strings.CutPrefix(line, "ERR "); ok {
		_ = conn.Close()
		if proc != 0 {
			_, _ = windows.WaitForSingleObject(proc, 3000)
			_ = windows.CloseHandle(proc)
		}
		if msg == "" {
			msg = "не удалось поднять TUN"
		}
		return nil, nil, errors.New(msg)
	}
	name := strings.TrimPrefix(line, "OK ")
	if !strings.HasPrefix(line, "OK ") || !interfaceName.MatchString(name) {
		_ = conn.Close()
		if proc != 0 {
			_ = windows.CloseHandle(proc)
		}
		return nil, nil, errors.New("не удалось поднять TUN")
	}
	dev := newFramedDevice(name, conn, nil)
	return dev, func() {
		_ = dev.Close()
		if proc != 0 {
			_, _ = windows.WaitForSingleObject(proc, 15000)
			_ = windows.CloseHandle(proc)
		}
	}, nil
}

func serveTun(args []string) error {
	cfg, err := parseTunArgs(args)
	if err != nil {
		return err
	}
	conn, err := dialPipe(cfg.Pipe)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := bringUp(conn, cfg); err != nil {
		_, _ = fmt.Fprintf(conn, "ERR %s\n", oneLine(err))
		return err
	}
	return nil
}

func bringUp(conn io.ReadWriteCloser, cfg tunArgs) error {
	if err := installWintunDLL(); err != nil {
		return err
	}
	name := "newvpn-" + randomHex(4)
	adapter, err := wintun.CreateAdapter(name, "Wintun", nil)
	if err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return errors.New("нужны права администратора")
		}
		return fmt.Errorf("не удалось создать интерфейс: %w", err)
	}
	session, err := adapter.StartSession(0x200000)
	if err != nil {
		_ = adapter.Close()
		return fmt.Errorf("не удалось открыть интерфейс: %w", err)
	}
	gw, gwLUID, gwIndex, err := defaultUpstream(adapter.LUID())
	if err != nil {
		session.End()
		_ = adapter.Close()
		return err
	}
	cleanup, err := configureInterface(name, cfg.Local, cfg.MTU, gw, gwLUID, gwIndex, adapter.LUID(), cfg.Servers)
	if err != nil {
		session.End()
		_ = adapter.Close()
		return err
	}
	if _, err := fmt.Fprintf(conn, "OK %s\n", name); err != nil {
		cleanup()
		session.End()
		_ = adapter.Close()
		return err
	}
	bridgeWintun(session, conn, func() {
		cleanup()
		session.End()
		_ = adapter.Close()
	})
	return nil
}

func bridgeWintun(session wintun.Session, conn io.ReadWriteCloser, onStop func()) {
	done := make(chan struct{}, 2)
	go func() {
		for {
			packet, err := session.ReceivePacket()
			if err != nil {
				if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
					_, _ = windows.WaitForSingleObject(session.ReadWaitEvent(), windows.INFINITE)
					continue
				}
				break
			}
			if len(packet) < 20 || len(packet) > 4096 || packet[0]>>4 != 4 {
				session.ReleaseReceivePacket(packet)
				continue
			}
			clone := append([]byte(nil), packet...)
			session.ReleaseReceivePacket(packet)
			if _, err := writePacketFrame(conn, clone); err != nil {
				break
			}
		}
		done <- struct{}{}
	}()
	go func() {
		r := bufio.NewReader(conn)
		for {
			pkt := make([]byte, 4096)
			n, err := readPacketFrame(r, pkt)
			if err != nil {
				break
			}
			buf, err := session.AllocateSendPacket(n)
			if err != nil {
				break
			}
			copy(buf, pkt[:n])
			session.SendPacket(buf)
		}
		done <- struct{}{}
	}()
	<-done
	if onStop != nil {
		onStop()
	}
	_ = conn.Close()
	<-done
}

func configureInterface(name, local string, mtu int, gateway string, gwLUID uint64, gwIndex uint32, tunLUID uint64, servers []string) (func(), error) {
	var undo []func()
	rollback := func() {
		for i := len(undo) - 1; i >= 0; i-- {
			undo[i]()
		}
	}
	tunIndex := uint32(0)
	if err := retry(func() error {
		tunIndex = interfaceIndex(tunLUID)
		if tunIndex == 0 {
			return errors.New("интерфейс ещё не появился")
		}
		return nil
	}); err != nil {
		return nil, err
	}
	// Иначе адрес навсегда остаётся tentative: Wintun не отвечает на ARP,
	// и Windows не отправляет с него пакеты.
	if err := retry(func() error {
		return prepareTunnelInterface(tunLUID, mtu)
	}); err != nil {
		return nil, err
	}
	if err := retry(func() error {
		return addTunnelAddress(tunLUID, tunIndex, net.ParseIP(local))
	}); err != nil {
		return nil, err
	}
	for _, spec := range windowsRoutePlan(gateway, servers) {
		spec := spec
		luid, index := gwLUID, gwIndex
		if spec.Tunnel {
			luid, index = tunLUID, tunIndex
		}
		row, err := addForward(luid, index, net.ParseIP(spec.Dest), spec.Bits, net.ParseIP(spec.Next))
		if err != nil && spec.Tunnel {
			err = retry(func() error {
				var addErr error
				row, addErr = addForward(luid, index, net.ParseIP(spec.Dest), spec.Bits, net.ParseIP(spec.Next))
				return addErr
			})
		}
		if err != nil {
			// Отдельный маршрут до шлюза необязателен: до него часто уже есть сеть интерфейса.
			if !spec.Tunnel && spec.Dest == gateway {
				continue
			}
			rollback()
			return nil, err
		}
		saved := row
		undo = append(undo, func() { _ = deleteForward(&saved) })
	}
	_ = netsh("interface", "ipv4", "set", "dnsservers", "name="+name, "source=static", "address=1.1.1.1", "register=none", "validate=no")
	_ = netsh("interface", "ipv4", "add", "dnsservers", "name="+name, "address=8.8.8.8", "index=2", "validate=no")
	_ = netsh("advfirewall", "firewall", "add", "rule", "name="+name, "dir=in", "action=allow", "interface="+name, "profile=any")
	undo = append(undo, func() {
		_ = netsh("advfirewall", "firewall", "delete", "rule", "name="+name)
	})
	return rollback, nil
}

func addForward(luid uint64, index uint32, dest net.IP, bits uint8, next net.IP) (windows.MibIpForwardRow2, error) {
	row := windows.MibIpForwardRow2{}
	procInitializeIpForwardEntry.Call(uintptr(unsafe.Pointer(&row)))
	row.InterfaceLuid = luid
	row.InterfaceIndex = index
	setSockaddr4(&row.DestinationPrefix.Prefix, dest)
	row.DestinationPrefix.PrefixLength = bits
	setSockaddr4(&row.NextHop, next)
	row.Metric = 1
	if row.SitePrefixLength > 32 {
		row.SitePrefixLength = 0
	}
	r, _, _ := procCreateIpForwardEntry2.Call(uintptr(unsafe.Pointer(&row)))
	if r == 0 || r == uintptr(windows.ERROR_OBJECT_ALREADY_EXISTS) {
		return row, nil
	}
	return row, fmt.Errorf("маршрут %s/%d: %s", dest, bits, syscall.Errno(r))
}

func deleteForward(row *windows.MibIpForwardRow2) error {
	r, _, _ := procDeleteIpForwardEntry2.Call(uintptr(unsafe.Pointer(row)))
	if r != 0 && r != uintptr(windows.ERROR_NOT_FOUND) {
		return syscall.Errno(r)
	}
	return nil
}

func interfaceIndex(luid uint64) uint32 {
	var idx uint32
	r, _, _ := procConvertInterfaceLuidToIndex.Call(uintptr(unsafe.Pointer(&luid)), uintptr(unsafe.Pointer(&idx)))
	if r != 0 {
		return 0
	}
	return idx
}

func setSockaddr4(sa *windows.RawSockaddrInet, ip net.IP) {
	sa.Family = windows.AF_INET
	v4 := ip.To4()
	if v4 == nil {
		v4 = net.IPv4zero.To4()
	}
	*(*[4]byte)(unsafe.Pointer(&sa.Data[0])) = *(*[4]byte)(v4)
}

func prepareTunnelInterface(luid uint64, mtu int) error {
	var row windows.MibIpInterfaceRow
	procInitializeIpInterfaceEntry.Call(uintptr(unsafe.Pointer(&row)))
	row.Family = windows.AF_INET
	row.InterfaceLuid = luid
	if err := windows.GetIpInterfaceEntry(&row); err != nil {
		return err
	}
	if row.SitePrefixLength > 32 {
		row.SitePrefixLength = 0
	}
	row.RouterDiscoveryBehavior = 0
	row.DadTransmits = 0
	row.UseAutomaticMetric = 0
	row.Metric = 0
	row.NlMtu = uint32(mtu)
	row.UseNeighborUnreachabilityDetection = 0
	row.ManagedAddressConfigurationSupported = 0
	row.OtherStatefulConfigurationSupported = 0
	r, _, _ := procSetIpInterfaceEntry.Call(uintptr(unsafe.Pointer(&row)))
	if r != 0 {
		return syscall.Errno(r)
	}
	return nil
}

func addTunnelAddress(luid uint64, index uint32, ip net.IP) error {
	var row windows.MibUnicastIpAddressRow
	procInitializeUnicastIpAddressEntry.Call(uintptr(unsafe.Pointer(&row)))
	setSockaddr4((*windows.RawSockaddrInet)(unsafe.Pointer(&row.Address)), ip)
	row.InterfaceLuid = luid
	row.InterfaceIndex = index
	row.OnLinkPrefixLength = 32
	row.DadState = windows.IpDadStatePreferred
	row.PrefixOrigin = windows.IpPrefixOriginManual
	row.SuffixOrigin = windows.IpSuffixOriginManual
	row.ValidLifetime = 0xffffffff
	row.PreferredLifetime = 0xffffffff
	row.SkipAsSource = 0
	r, _, _ := procCreateUnicastIpAddressEntry.Call(uintptr(unsafe.Pointer(&row)))
	if r != 0 && r != uintptr(windows.ERROR_OBJECT_ALREADY_EXISTS) {
		return syscall.Errno(r)
	}
	return nil
}

func installWintunDLL() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	path := filepath.Join(filepath.Dir(exe), "wintun.dll")
	existing, err := os.ReadFile(path)
	if err == nil && bytes.Equal(existing, wintunDLL) {
		return nil
	}
	if err := os.WriteFile(path, wintunDLL, 0o644); err != nil {
		return fmt.Errorf("не удалось записать wintun.dll рядом с программой: %w", err)
	}
	return nil
}

func defaultUpstream(skipLUID uint64) (gateway string, luid uint64, index uint32, err error) {
	var table *windows.MibIpForwardTable2
	if err = windows.GetIpForwardTable2(windows.AF_INET, &table); err != nil {
		return "", 0, 0, fmt.Errorf("таблица маршрутов: %w", err)
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	bestMetric := uint32(0xffffffff)
	found := false
	for _, row := range table.Rows() {
		if row.DestinationPrefix.PrefixLength != 0 || row.DestinationPrefix.Prefix.Family != windows.AF_INET {
			continue
		}
		if row.Loopback != 0 || row.InterfaceLuid == 0 || row.InterfaceLuid == skipLUID {
			continue
		}
		ip := ipv4FromSockaddr(row.NextHop)
		if ip == nil {
			continue
		}
		if row.Metric < bestMetric {
			bestMetric = row.Metric
			gateway = ip.String()
			luid = row.InterfaceLuid
			index = row.InterfaceIndex
			found = true
		}
	}
	if !found {
		return "", 0, 0, errors.New("не найден маршрут по умолчанию")
	}
	return gateway, luid, index, nil
}

func ipv4FromSockaddr(sa windows.RawSockaddrInet) net.IP {
	if sa.Family != windows.AF_INET {
		return nil
	}
	b := (*[4]byte)(unsafe.Pointer(&sa.Data[0]))
	return net.IPv4(b[0], b[1], b[2], b[3]).To4()
}

func createPipe(name string) (windows.Handle, error) {
	path, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;SY)(A;;GA;;;BA)")
	if err != nil {
		return 0, err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	return windows.CreateNamedPipe(
		path,
		windows.PIPE_ACCESS_DUPLEX,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
		1,
		1<<20,
		1<<20,
		0,
		sa,
	)
}

func waitPipe(handle windows.Handle) (*pipeIO, error) {
	err := windows.ConnectNamedPipe(handle, nil)
	if err != nil && !errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
		return nil, err
	}
	return &pipeIO{h: handle}, nil
}

func dialPipe(name string) (*pipeIO, error) {
	path, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	handle, err := windows.CreateFile(path, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return nil, err
	}
	return &pipeIO{h: handle}, nil
}

type pipeIO struct {
	h windows.Handle
}

func (p *pipeIO) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	var n uint32
	err := windows.ReadFile(p.h, b, &n, nil)
	if n == 0 && err == nil {
		return 0, io.EOF
	}
	if err != nil {
		return int(n), err
	}
	return int(n), nil
}

func (p *pipeIO) Write(b []byte) (int, error) {
	total := 0
	for len(b) > 0 {
		var n uint32
		err := windows.WriteFile(p.h, b, &n, nil)
		total += int(n)
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
		b = b[n:]
	}
	return total, nil
}

func (p *pipeIO) Close() error {
	if p == nil || p.h == 0 {
		return nil
	}
	err := windows.CloseHandle(p.h)
	p.h = 0
	return err
}

func readLine(r io.Reader) (string, error) {
	var buf []byte
	tmp := make([]byte, 1)
	for len(buf) < 512 {
		n, err := r.Read(tmp)
		if n == 1 {
			if tmp[0] == '\n' {
				return strings.TrimSpace(string(buf)), nil
			}
			buf = append(buf, tmp[0])
			continue
		}
		if err != nil {
			return "", err
		}
	}
	return "", errors.New("слишком длинный ответ помощника")
}

func runElevated(exe string, args []string) (windows.Handle, error) {
	verb, err := windows.UTF16PtrFromString("runas")
	if err != nil {
		return 0, err
	}
	file, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return 0, err
	}
	params, err := windows.UTF16PtrFromString(strings.Join(args, " "))
	if err != nil {
		return 0, err
	}
	info := shellExecuteInfoW{
		fMask:        seeMaskNoCloseProcess,
		lpVerb:       verb,
		lpFile:       file,
		lpParameters: params,
		nShow:        windows.SW_HIDE,
	}
	info.cbSize = uint32(unsafe.Sizeof(info))
	r, _, callErr := procShellExecuteExW.Call(uintptr(unsafe.Pointer(&info)))
	if r == 0 {
		if errors.Is(callErr, windows.ERROR_CANCELLED) {
			return 0, errors.New("запрос прав администратора отменён")
		}
		if callErr != nil && callErr != windows.ERROR_SUCCESS {
			return 0, fmt.Errorf("запрос прав администратора отклонён: %w", callErr)
		}
		return 0, errors.New("запрос прав администратора отклонён")
	}
	if info.hProcess == 0 {
		return 0, errors.New("не удалось дождаться процесса администратора")
	}
	return info.hProcess, nil
}

func hideConsole() {
	hwnd, _, _ := procGetConsoleWindow.Call()
	if hwnd != 0 {
		_, _, _ = procShowWindow.Call(hwnd, uintptr(windows.SW_HIDE))
	}
}

func netsh(args ...string) error {
	return runTool("netsh", args...)
}

func runTool(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		text := strings.TrimSpace(string(out))
		if text == "" {
			return err
		}
		return fmt.Errorf("%s", text)
	}
	return nil
}

func retry(fn func() error) error {
	var err error
	for i := 0; i < 25; i++ {
		err = fn()
		if err == nil {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return err
}

func hostOnly(s string) (string, error) {
	if ip, _, err := net.ParseCIDR(s); err == nil {
		if v4 := ip.To4(); v4 != nil {
			return v4.String(), nil
		}
		return "", errors.New("для TUN нужен адрес IPv4")
	}
	if validIPv4(s) {
		return net.ParseIP(s).To4().String(), nil
	}
	return "", errors.New("для TUN нужен адрес IPv4")
}

func randomHex(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return strings.Repeat("0", n*2)
	}
	return hex.EncodeToString(buf)
}

func oneLine(err error) string {
	if err == nil {
		return ""
	}
	s := strings.Join(strings.Fields(err.Error()), " ")
	if len(s) > 400 {
		s = s[:400]
	}
	return s
}
