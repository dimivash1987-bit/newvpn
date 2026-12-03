package setup

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"newvpn/internal/acme"
	"newvpn/internal/cli"
	"newvpn/internal/config"
	"newvpn/internal/daemon"
	"newvpn/internal/server"
)

// ServerMenu открывает консольное меню настроек сервера.
func ServerMenu(configPath string) {
	if strings.TrimSpace(configPath) == "" {
		configPath = config.DefaultServerPath()
	}
	ui := newServerMenu(os.Stdin, os.Stdout, configPath)
	ui.loop()
}

type serverMenu struct {
	console
	path string
	cfg  config.Server
}

func newServerMenu(in io.Reader, out io.Writer, path string) *serverMenu {
	m := &serverMenu{console: newConsole(in, out), path: path, cfg: config.NewServer()}
	cfg, err := config.ReadServer(path)
	if err == nil {
		m.cfg = cfg
		return m
	}
	if !os.IsNotExist(err) {
		m.printf("Не удалось прочитать %s: %v\nБудут использованы пустые настройки.\n", path, err)
	}
	return m
}

func (m *serverMenu) loop() {
	for {
		m.render()
		m.printf("\nКоманда: ")
		choice, ok := m.line()
		if !ok {
			return
		}
		switch choice {
		case "0", "q", "выход":
			return
		case "1":
			v, ok := m.edit("Адрес прослушивания", m.cfg.Listen, false)
			if !ok {
				return
			}
			m.cfg.Listen = v
		case "2":
			if !m.editPassword() {
				return
			}
		case "3":
			v, ok := m.edit("Каталог сайта, «-» чтобы очистить", m.cfg.SiteDir, true)
			if !ok {
				return
			}
			m.cfg.SiteDir = v
		case "4":
			v, ok := m.edit("Домен", m.cfg.Domain, true)
			if !ok {
				return
			}
			m.cfg.Domain = v
		case "5":
			v, ok := m.edit("Почта Let's Encrypt", m.cfg.Email, true)
			if !ok {
				return
			}
			m.cfg.Email = v
		case "6":
			v, ok := m.edit("Путь к сертификату, «-» чтобы очистить", m.cfg.Cert, true)
			if !ok {
				return
			}
			m.cfg.Cert = v
		case "7":
			v, ok := m.edit("Путь к ключу, «-» чтобы очистить", m.cfg.Key, true)
			if !ok {
				return
			}
			m.cfg.Key = v
		case "8":
			if !m.tunMenu() {
				return
			}
		case "9":
			m.issue(false)
		case "10":
			m.issue(true)
		case "11":
			m.save()
		case "12":
			m.run()
		case "13":
			m.background()
		case "14":
			m.stopBackground()
		case "15":
			if !m.changePath() {
				return
			}
		default:
			m.printf("Нет такого пункта: %s\n", choice)
		}
	}
}

func (m *serverMenu) render() {
	pass := "не задан"
	if m.cfg.Password != "" {
		pass = fmt.Sprintf("задан, %d символов", len(m.cfg.Password))
	}
	tun := "выключен"
	if m.cfg.Tun != nil && m.cfg.Tun.Enabled {
		tun = "включён, " + m.cfg.Tun.Address
	}
	_, pidPath := daemon.Paths(m.path)
	bg := "не запущен"
	if pid, ok := daemon.Status(pidPath); ok {
		bg = fmt.Sprintf("работает, pid %d", pid)
	}
	m.printf("\nnewvpn — сервер\nФайл: %s\nФон: %s\n\n", m.path, bg)
	m.printf(" 1  Адрес                 %s\n", dash(m.cfg.Listen))
	m.printf(" 2  Пароль                %s\n", pass)
	m.printf(" 3  Каталог сайта         %s\n", dash(m.cfg.SiteDir))
	m.printf(" 4  Домен                 %s\n", dash(m.cfg.Domain))
	m.printf(" 5  Почта Let's Encrypt   %s\n", dash(m.cfg.Email))
	m.printf(" 6  Сертификат            %s\n", dash(m.cfg.Cert))
	m.printf(" 7  Ключ                  %s\n", dash(m.cfg.Key))
	m.printf(" 8  TUN                   %s\n", tun)
	m.printf(" 9  Получить сертификат Let's Encrypt\n")
	m.printf("10  Тестовый сертификат Let's Encrypt\n")
	m.printf("11  Сохранить\n")
	m.printf("12  Запустить сервер\n")
	m.printf("13  Запустить в фоне\n")
	m.printf("14  Остановить фоновый сервер\n")
	m.printf("15  Другой файл настроек\n")
	m.printf(" 0  Выход\n")
}

func (m *serverMenu) editPassword() bool {
	m.printf("Новый пароль, пустая строка — не менять, gen — сгенерировать: ")
	s, ok := m.line()
	if !ok {
		return false
	}
	if s == "" {
		return true
	}
	if s == "gen" || s == "сгенерировать" {
		p, err := config.RandomPassword()
		if err != nil {
			m.printf("Не удалось сгенерировать пароль: %v\n", err)
			return true
		}
		m.cfg.Password = p
		m.printf("Новый пароль: %s\nЗапишите его в клиент. Он больше не будет показан.\n", p)
		return true
	}
	if len(s) < 12 {
		m.printf("Пароль короче 12 символов, не сохранён в памяти.\n")
		return true
	}
	m.cfg.Password = s
	return true
}

func (m *serverMenu) tunMenu() bool {
	if m.cfg.Tun == nil {
		cfg := config.NewServer()
		m.cfg.Tun = cfg.Tun
	}
	for {
		t := m.cfg.Tun
		state := "выключен"
		if t.Enabled {
			state = "включён"
		}
		m.printf("\nTUN: %s\n", state)
		m.printf(" 1  Включён     %s\n", state)
		m.printf(" 2  Имя         %s\n", t.Name)
		m.printf(" 3  Адрес       %s\n", t.Address)
		m.printf(" 4  MTU         %d\n", t.MTU)
		nat := "нет"
		if t.NAT {
			nat = "да"
		}
		m.printf(" 5  NAT         %s\n", nat)
		m.printf(" 0  Назад\nКоманда: ")
		choice, ok := m.line()
		if !ok {
			return false
		}
		switch choice {
		case "0":
			return true
		case "1":
			v, ok := m.editBool("Включить TUN", t.Enabled)
			if !ok {
				return false
			}
			t.Enabled = v
		case "2":
			v, ok := m.edit("Имя интерфейса", t.Name, false)
			if !ok {
				return false
			}
			t.Name = v
		case "3":
			v, ok := m.edit("Адрес", t.Address, false)
			if !ok {
				return false
			}
			t.Address = v
		case "4":
			v, ok := m.editInt("MTU", t.MTU)
			if !ok {
				return false
			}
			t.MTU = v
		case "5":
			v, ok := m.editBool("NAT", t.NAT)
			if !ok {
				return false
			}
			t.NAT = v
		default:
			m.printf("Нет такого пункта: %s\n", choice)
		}
	}
}

func (m *serverMenu) issue(staging bool) {
	if strings.TrimSpace(m.cfg.Domain) == "" {
		v, ok := m.edit("Домен", "", false)
		if !ok || strings.TrimSpace(v) == "" {
			return
		}
		m.cfg.Domain = v
	}
	if strings.TrimSpace(m.cfg.Email) == "" {
		v, ok := m.edit("Почта", "", false)
		if !ok || strings.TrimSpace(v) == "" {
			return
		}
		m.cfg.Email = v
	}
	if staging {
		m.printf("Тестовый сертификат не подходит для обычного браузера и заменит боевой файл, если он лежит там же.\n")
	}
	m.printf("Домен %s должен указывать на этот сервер. Порт 80 будет занят на время проверки.\n", m.cfg.Domain)
	m.printf("Запрос означает согласие с условиями службы Let's Encrypt.\n")
	if !m.confirm("Продолжить") {
		return
	}
	dir := filepath.Dir(m.path)
	cert, key, err := acme.Obtain(m.out, acme.Options{
		Domain:  m.cfg.Domain,
		Email:   m.cfg.Email,
		Dir:     dir,
		Staging: staging,
	})
	if err != nil {
		m.printf("Сертификат не получен: %v\n", err)
		return
	}
	m.cfg.Cert = cert
	m.cfg.Key = key
	m.save()
}

func (m *serverMenu) save() {
	if err := config.SaveServer(m.path, m.cfg); err != nil {
		m.printf("Не удалось сохранить %s: %v\n", m.path, err)
		return
	}
	m.printf("Сохранено: %s\n", m.path)
}

func (m *serverMenu) run() {
	cfg, err := config.PrepareServer(m.cfg)
	if err != nil {
		m.printf("Сервер не запущен: %v\n", err)
		return
	}
	m.cfg = cfg
	m.save()
	srv, err := server.New(cfg)
	if err != nil {
		m.printf("Сервер не запущен: %v\n", err)
		return
	}
	m.printf("Сервер запущен. Ctrl+C возвращает в меню.\n")
	ctx, stop := cli.NotifyContext()
	err = srv.Run(ctx)
	stop()
	if err != nil {
		m.printf("Сервер остановился: %v\n", err)
	}
}

func (m *serverMenu) background() {
	cfg, err := config.PrepareServer(m.cfg)
	if err != nil {
		m.printf("Сервер не запущен: %v\n", err)
		return
	}
	m.cfg = cfg
	m.save()
	logPath, pidPath := daemon.Paths(m.path)
	exe, err := os.Executable()
	if err != nil {
		m.printf("Сервер не запущен: %v\n", err)
		return
	}
	pid, err := daemon.Start(exe, []string{"-config", m.path}, logPath, pidPath)
	if err != nil {
		m.printf("Сервер не запущен: %v\n", err)
		return
	}
	m.printf("Сервер запущен в фоне, pid %d.\nЖурнал: %s\nОстановить: пункт 14 или newvpn-server -config %s -stop\n", pid, logPath, m.path)
}

func (m *serverMenu) stopBackground() {
	_, pidPath := daemon.Paths(m.path)
	if err := daemon.Stop(pidPath); err != nil {
		m.printf("%v\n", err)
		return
	}
	m.printf("Фоновому серверу отправлен сигнал остановки.\n")
}

func (m *serverMenu) changePath() bool {
	v, ok := m.edit("Файл настроек", m.path, false)
	if !ok {
		return false
	}
	if v == "" || v == m.path {
		return true
	}
	m.path = v
	cfg, err := config.ReadServer(v)
	if err == nil {
		m.cfg = cfg
		m.printf("Прочитан %s\n", v)
		return true
	}
	if os.IsNotExist(err) {
		m.printf("Файла ещё нет. Текущие значения будут записаны при сохранении.\n")
		return true
	}
	m.printf("Не удалось прочитать %s: %v\n", v, err)
	return true
}
