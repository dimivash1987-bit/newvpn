//go:build darwin

package gui

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"newvpn/internal/version"
)

const infoPlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleName</key>
	<string>newvpn</string>
	<key>CFBundleDisplayName</key>
	<string>newvpn</string>
	<key>CFBundleIdentifier</key>
	<string>com.newvpn.client</string>
	<key>CFBundleVersion</key>
	<string>%s</string>
	<key>CFBundleShortVersionString</key>
	<string>%s</string>
	<key>CFBundleExecutable</key>
	<string>newvpn</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>LSMinimumSystemVersion</key>
	<string>12.0</string>
	<key>NSHighResolutionCapable</key>
	<true/>
	<key>LSUIElement</key>
	<true/>
</dict>
</plist>
`

// installApp копирует клиент в «Программы» и открывает установленную копию.
// quit сообщает, что текущий процесс — не установленная копия и его можно закрыть.
func installApp() (message string, quit bool) {
	dest, err := installDestination()
	if err != nil {
		return err.Error(), false
	}
	exe, err := os.Executable()
	if err != nil {
		return err.Error(), false
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	if app, ok := bundleOf(exe); ok && sameFile(app, dest) {
		return "Приложение уже установлено: " + dest, false
	}
	if err := os.RemoveAll(dest); err != nil && !os.IsNotExist(err) {
		return err.Error(), false
	}
	if app, ok := bundleOf(exe); ok {
		if err := exec.Command("ditto", app, dest).Run(); err != nil {
			return "не удалось скопировать приложение: " + err.Error(), false
		}
	} else if err := installBinary(exe, dest); err != nil {
		return err.Error(), false
	}
	_ = exec.Command("codesign", "--force", "--deep", "--sign", "-", dest).Run()
	if err := exec.Command("open", dest).Start(); err != nil {
		return "установлено в " + dest + ", но не открылось: " + err.Error(), false
	}
	return "Приложение установлено и открыто: " + dest, true
}

func installBinary(exe, dest string) error {
	macOS := filepath.Join(dest, "Contents", "MacOS")
	if err := os.MkdirAll(macOS, 0o755); err != nil {
		return err
	}
	ver := version.Version
	if ver == "" {
		ver = "dev"
	}
	plist := fmt.Sprintf(infoPlist, ver, ver)
	if err := os.WriteFile(filepath.Join(dest, "Contents", "Info.plist"), []byte(plist), 0o644); err != nil {
		return err
	}
	out, err := os.OpenFile(filepath.Join(macOS, "newvpn"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	in, err := os.Open(exe)
	if err != nil {
		out.Close()
		return err
	}
	_, copyErr := io.Copy(out, in)
	in.Close()
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}

func installDestination() (string, error) {
	if writable("/Applications") {
		return "/Applications/newvpn.app", nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(home, "Applications")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	return filepath.Join(dir, "newvpn.app"), nil
}

func writable(dir string) bool {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return false
	}
	f, err := os.CreateTemp(dir, ".newvpn-write-*")
	if err != nil {
		return false
	}
	name := f.Name()
	f.Close()
	os.Remove(name)
	return true
}

func bundleOf(exe string) (string, bool) {
	macOS := filepath.Dir(exe)
	contents := filepath.Dir(macOS)
	app := filepath.Dir(contents)
	if filepath.Base(macOS) == "MacOS" && filepath.Base(contents) == "Contents" && strings.HasSuffix(app, ".app") {
		return app, true
	}
	return "", false
}

func sameFile(a, b string) bool {
	if a == b {
		return true
	}
	ia, errA := os.Stat(a)
	ib, errB := os.Stat(b)
	if errA != nil || errB != nil {
		return false
	}
	return os.SameFile(ia, ib)
}
