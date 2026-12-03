//go:build darwin || windows

// Окно настроек клиента для macOS и Windows.
package gui

import (
	"context"
	"image/color"
	"io"
	"log"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"

	"gioui.org/app"
	"gioui.org/font/gofont"
	"gioui.org/io/system"
	"gioui.org/layout"
	"gioui.org/op"
	"gioui.org/op/paint"
	"gioui.org/text"
	"gioui.org/unit"
	"gioui.org/widget"
	"gioui.org/widget/material"

	"newvpn/internal/client"
	"newvpn/internal/config"
)

// Run открывает окно и, на macOS, значок в строке меню.
func Run(path string) {
	ui := newUI(path)
	bindTray(ui)
	go ui.openWindow()
	app.Main()
}

type formUI struct {
	path string
	cfg  config.Client
	th   *material.Theme
	list widget.List

	server, sni, pass, pin, ca, socks, http widget.Editor
	tunAddr, tunPeer, tunMTU                widget.Editor
	insecure, tunOn                         widget.Bool
	fp                                      int
	fpBtn, saveBtn, connBtn, discBtn        widget.Clickable
	installBtn                              widget.Clickable

	mu        sync.Mutex
	status    string
	logText   string
	running   bool
	connected bool
	opening   bool
	trayOn    bool
	cancel    context.CancelFunc
	win       *app.Window
}

func newUI(path string) *formUI {
	th := material.NewTheme()
	th.Shaper = text.NewShaper(text.WithCollection(gofont.Collection()))
	th.Palette.Bg = color.NRGBA{R: 0xf6, G: 0xf3, B: 0xec, A: 0xff}
	th.Palette.Fg = color.NRGBA{R: 0x1c, G: 0x19, B: 0x15, A: 0xff}
	th.Palette.ContrastBg = color.NRGBA{R: 0x2c, G: 0x4a, B: 0x34, A: 0xff}
	th.Palette.ContrastFg = color.NRGBA{R: 0xff, G: 0xff, B: 0xff, A: 0xff}

	ui := &formUI{path: path, th: th, cfg: config.NewClient()}
	ui.list.Axis = layout.Vertical
	for _, ed := range ui.editors() {
		ed.SingleLine = true
	}
	ui.pass.Mask = '•'

	cfg, err := config.ReadClient(path)
	if err != nil {
		if os.IsNotExist(err) {
			ui.status = "Новый файл настроек"
		} else {
			ui.status = err.Error()
		}
		cfg = config.NewClient()
	} else {
		ui.status = "Настройки загружены"
	}
	ui.cfg = cfg
	ui.server.SetText(cfg.Server)
	ui.sni.SetText(cfg.SNI)
	ui.pass.SetText(cfg.Password)
	ui.pin.SetText(cfg.Pin)
	ui.ca.SetText(cfg.CAFile)
	ui.socks.SetText(cfg.SOCKS)
	ui.http.SetText(cfg.HTTP)
	if cfg.Tun != nil {
		ui.tunOn.Value = cfg.Tun.Enabled
		ui.tunAddr.SetText(cfg.Tun.Address)
		ui.tunPeer.SetText(cfg.Tun.Peer)
		ui.tunMTU.SetText(strconv.Itoa(cfg.Tun.MTU))
	}
	ui.insecure.Value = cfg.Insecure
	for i, name := range config.Fingerprints() {
		if name == cfg.Fingerprint {
			ui.fp = i
		}
	}
	log.SetFlags(log.Ltime)
	log.SetOutput(io.MultiWriter(os.Stderr, ui))
	return ui
}

func (u *formUI) editors() []*widget.Editor {
	return []*widget.Editor{&u.server, &u.sni, &u.pass, &u.pin, &u.ca, &u.socks, &u.http, &u.tunAddr, &u.tunPeer, &u.tunMTU}
}

func (u *formUI) Write(p []byte) (int, error) {
	u.mu.Lock()
	u.logText += string(p)
	if len(u.logText) > 12000 {
		u.logText = u.logText[len(u.logText)-12000:]
	}
	win := u.win
	u.mu.Unlock()
	if win != nil {
		win.Invalidate()
	}
	return len(p), nil
}

func (u *formUI) openWindow() {
	u.mu.Lock()
	if u.win != nil {
		w := u.win
		u.mu.Unlock()
		setAppAccessory(false)
		w.Perform(system.ActionRaise)
		return
	}
	if u.opening {
		u.mu.Unlock()
		return
	}
	u.opening = true
	u.mu.Unlock()

	setAppAccessory(false)
	w := new(app.Window)
	w.Option(
		app.Title("newvpn"),
		app.Size(unit.Dp(560), unit.Dp(780)),
		app.MinSize(unit.Dp(440), unit.Dp(560)),
	)
	u.mu.Lock()
	u.win = w
	u.opening = false
	u.mu.Unlock()

	err := u.loop(w)
	u.mu.Lock()
	u.win = nil
	u.mu.Unlock()
	if runtime.GOOS == "darwin" {
		setAppAccessory(true)
		return
	}
	if err != nil {
		log.Printf("окно закрыто: %v", err)
	}
	u.disconnect()
	os.Exit(0)
}

func (u *formUI) loop(w *app.Window) error {
	var ops op.Ops
	for {
		switch e := w.Event().(type) {
		case app.DestroyEvent:
			return e.Err
		case app.FrameEvent:
			if !u.trayOn {
				u.trayOn = true
				startTray()
			}
			gtx := app.NewContext(&ops, e)
			u.layout(gtx)
			e.Frame(&ops)
		}
	}
}

func (u *formUI) layout(gtx layout.Context) layout.Dimensions {
	if u.fpBtn.Clicked(gtx) {
		u.fp = (u.fp + 1) % len(config.Fingerprints())
	}
	if u.saveBtn.Clicked(gtx) {
		u.save()
	}
	if u.connBtn.Clicked(gtx) {
		u.connect()
	}
	if u.discBtn.Clicked(gtx) {
		u.disconnect()
	}
	if u.installBtn.Clicked(gtx) {
		u.install()
	}

	paint.Fill(gtx.Ops, u.th.Palette.Bg)
	u.mu.Lock()
	status := u.status
	journal := tail(u.logText, 8)
	running := u.running
	connected := u.connected
	u.mu.Unlock()
	connLabel := "Подключить"
	if running && !connected {
		connLabel = "Подключение…"
	} else if connected {
		connLabel = "Подключено"
	}

	rows := []layout.Widget{
		func(gtx layout.Context) layout.Dimensions {
			return material.H5(u.th, "newvpn").Layout(gtx)
		},
		func(gtx layout.Context) layout.Dimensions {
			return material.Body1(u.th, status).Layout(gtx)
		},
		func(gtx layout.Context) layout.Dimensions {
			return layout.Flex{Axis: layout.Horizontal}.Layout(gtx,
				layout.Flexed(1, material.Button(u.th, &u.connBtn, connLabel).Layout),
				layout.Rigid(layout.Spacer{Width: unit.Dp(8)}.Layout),
				layout.Flexed(1, material.Button(u.th, &u.discBtn, "Отключить").Layout),
			)
		},
		func(gtx layout.Context) layout.Dimensions {
			return material.Caption(u.th, u.path).Layout(gtx)
		},
		u.labeled("Сервер", &u.server),
		u.labeled("SNI", &u.sni),
		u.labeled("Пароль", &u.pass),
		func(gtx layout.Context) layout.Dimensions {
			name := config.Fingerprints()[u.fp]
			return material.Button(u.th, &u.fpBtn, "Отпечаток: "+name).Layout(gtx)
		},
		u.labeled("Закрепление ключа (SHA-256)", &u.pin),
		u.labeled("Файл своего CA", &u.ca),
		func(gtx layout.Context) layout.Dimensions {
			return material.CheckBox(u.th, &u.insecure, "Не проверять сертификат").Layout(gtx)
		},
		u.labeled("SOCKS5", &u.socks),
		u.labeled("HTTP-прокси", &u.http),
	}
	if runtime.GOOS == "windows" {
		rows = append(rows, func(gtx layout.Context) layout.Dimensions {
			return material.Body2(u.th, "На Windows полный TUN недоступен. Используются локальные прокси.").Layout(gtx)
		})
	} else {
		rows = append(rows,
			func(gtx layout.Context) layout.Dimensions {
				return material.CheckBox(u.th, &u.tunOn, "Полный TUN (система запросит пароль администратора)").Layout(gtx)
			},
			u.labeled("Адрес клиента", &u.tunAddr),
			u.labeled("Адрес сервера в туннеле", &u.tunPeer),
			u.labeled("MTU", &u.tunMTU),
			func(gtx layout.Context) layout.Dimensions {
				return material.Button(u.th, &u.installBtn, "Установить приложение").Layout(gtx)
			},
		)
	}
	rows = append(rows,
		func(gtx layout.Context) layout.Dimensions {
			return material.Button(u.th, &u.saveBtn, "Сохранить").Layout(gtx)
		},
		func(gtx layout.Context) layout.Dimensions {
			if journal == "" {
				journal = "Журнал появится после подключения."
			}
			return material.Body2(u.th, journal).Layout(gtx)
		},
	)

	return layout.UniformInset(unit.Dp(16)).Layout(gtx, func(gtx layout.Context) layout.Dimensions {
		return material.List(u.th, &u.list).Layout(gtx, len(rows), func(gtx layout.Context, i int) layout.Dimensions {
			return layout.Inset{Bottom: unit.Dp(10)}.Layout(gtx, rows[i])
		})
	})
}

func (u *formUI) labeled(title string, ed *widget.Editor) layout.Widget {
	return func(gtx layout.Context) layout.Dimensions {
		return layout.Flex{Axis: layout.Vertical}.Layout(gtx,
			layout.Rigid(material.Body2(u.th, title).Layout),
			layout.Rigid(layout.Spacer{Height: unit.Dp(2)}.Layout),
			layout.Rigid(material.Editor(u.th, ed, "").Layout),
		)
	}
}

func (u *formUI) form() config.Client {
	cfg := u.cfg
	base := config.NewClient()
	if cfg.Tun != nil {
		t := *cfg.Tun
		cfg.Tun = &t
	} else {
		cfg.Tun = base.Tun
	}
	cfg.Server = strings.TrimSpace(u.server.Text())
	cfg.SNI = strings.TrimSpace(u.sni.Text())
	cfg.Password = u.pass.Text()
	cfg.Pin = strings.TrimSpace(u.pin.Text())
	cfg.CAFile = strings.TrimSpace(u.ca.Text())
	cfg.SOCKS = strings.TrimSpace(u.socks.Text())
	cfg.HTTP = strings.TrimSpace(u.http.Text())
	cfg.Insecure = u.insecure.Value
	cfg.Fingerprint = config.Fingerprints()[u.fp]
	cfg.Tun.Enabled = u.tunOn.Value
	cfg.Tun.Address = strings.TrimSpace(u.tunAddr.Text())
	cfg.Tun.Peer = strings.TrimSpace(u.tunPeer.Text())
	if n, err := strconv.Atoi(strings.TrimSpace(u.tunMTU.Text())); err == nil {
		cfg.Tun.MTU = n
	}
	return cfg
}

func (u *formUI) save() {
	cfg := u.form()
	if err := config.SaveClient(u.path, cfg); err != nil {
		u.setStatus(err.Error())
		return
	}
	u.cfg = cfg
	u.setStatus("Сохранено")
}

func (u *formUI) connect() {
	u.mu.Lock()
	if u.running {
		connected := u.connected
		u.mu.Unlock()
		if connected {
			u.setStatus("Уже подключено")
		} else {
			u.setStatus("Уже идёт подключение")
		}
		return
	}
	u.mu.Unlock()

	cfg := u.form()
	if runtime.GOOS == "windows" && cfg.Tun != nil {
		t := *cfg.Tun
		t.Enabled = false
		cfg.Tun = &t
	}
	prepared, err := config.PrepareClient(cfg)
	if err != nil {
		u.setStatus(err.Error())
		return
	}
	if err := config.SaveClient(u.path, prepared); err != nil {
		u.setStatus(err.Error())
		return
	}
	u.cfg = prepared
	ctx, cancel := context.WithCancel(context.Background())
	u.mu.Lock()
	u.cancel = cancel
	u.running = true
	u.connected = false
	u.status = "Подключение…"
	u.mu.Unlock()
	u.note(false, "Подключение…")
	go func() {
		err := client.Run(ctx, prepared, func(connected bool, message string) {
			u.mu.Lock()
			u.connected = connected
			u.status = message
			u.mu.Unlock()
			state := 1
			if connected {
				state = 2
			}
			updateTray(message, state)
			u.invalidate()
		})
		u.mu.Lock()
		u.running = false
		u.connected = false
		u.cancel = nil
		if err != nil {
			u.status = err.Error()
		} else {
			u.status = "Отключено"
		}
		msg := u.status
		u.mu.Unlock()
		updateTray(msg, 0)
		u.invalidate()
	}()
}

func (u *formUI) disconnect() {
	u.mu.Lock()
	cancel := u.cancel
	u.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (u *formUI) install() {
	msg, quit := installApp()
	u.setStatus(msg)
	if quit {
		go os.Exit(0)
	}
}

func (u *formUI) note(connected bool, msg string) {
	state := 0
	if connected {
		state = 2
	} else if msg == "Подключение…" {
		state = 1
	}
	updateTray(msg, state)
	u.invalidate()
}

func (u *formUI) setStatus(s string) {
	u.mu.Lock()
	u.status = s
	u.mu.Unlock()
	u.invalidate()
}

func (u *formUI) invalidate() {
	u.mu.Lock()
	win := u.win
	u.mu.Unlock()
	if win != nil {
		win.Invalidate()
	}
}

func tail(s string, n int) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	lines := strings.Split(s, "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
