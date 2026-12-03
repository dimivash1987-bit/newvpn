package setup

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"newvpn/internal/cli"
	"newvpn/internal/client"
	"newvpn/internal/config"
)

// ClientMenu открывает консольное меню клиента.
func ClientMenu(configPath string) {
	if strings.TrimSpace(configPath) == "" {
		configPath = config.DefaultClientPath()
	}
	ui := newClientMenu(os.Stdin, os.Stdout, configPath)
	ui.loop()
}

type clientMenu struct {
	console
	path string
	cfg  config.Client
}

func newClientMenu(in io.Reader, out io.Writer, path string) *clientMenu {
	m := &clientMenu{console: newConsole(in, out), path: path, cfg: config.NewClient()}
	cfg, err := config.ReadClient(path)
	if err == nil {
		m.cfg = cfg
		return m
	}
	if !os.IsNotExist(err) {
		m.printf("Не удалось прочитать %s: %v\nБудут использованы пустые настройки.\n", path, err)
	}
	return m
}

func (m *clientMenu) loop() {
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
			v, ok := m.edit("Сервер host:port", m.cfg.Server, false)
			if !ok {
				return
			}
			m.cfg.Server = v
		case "2":
			v, ok := m.edit("SNI, «-» чтобы очистить", m.cfg.SNI, true)
			if !ok {
				return
			}
			m.cfg.SNI = v
		case "3":
			if !m.editPassword() {
				return
			}
		case "4":
			if !m.editFingerprint() {
				return
			}
		case "5":
			v, ok := m.edit("Отпечаток ключа SHA-256, «-» чтобы очистить", m.cfg.Pin, true)
			if !ok {
				return
			}
			m.cfg.Pin = v
		case "6":
			v, ok := m.edit("Файл CA, «-» чтобы очистить", m.cfg.CAFile, true)
			if !ok {
				return
			}
			m.cfg.CAFile = v
		case "7":
			v, ok := m.editBool("Не проверять сертификат", m.cfg.Insecure)
			if !ok {
				return
			}
			m.cfg.Insecure = v
		case "8":
			v, ok := m.edit("Адрес SOCKS, «-» чтобы выключить", m.cfg.SOCKS, true)
			if !ok {
				return
			}
			m.cfg.SOCKS = v
		case "9":
			v, ok := m.edit("Адрес HTTP-прокси, «-» чтобы выключить", m.cfg.HTTP, true)
			if !ok {
				return
			}
			m.cfg.HTTP = v
		case "10":
			if !m.tunMenu() {
				return
			}
		case "11":
			m.save()
		case "12":
			m.connect()
		case "13":
			if !m.changePath() {
				return
			}
		default:
			m.printf("Нет такого пункта: %s\n", choice)
		}
	}
}

func (m *clientMenu) render() {
	pass := "не задан"
	if m.cfg.Password != "" {
		pass = fmt.Sprintf("задан, %d символов", len(m.cfg.Password))
	}
	insecure := "нет"
	if m.cfg.Insecure {
		insecure = "да"
	}
	tun := "выключен"
	if m.cfg.Tun != nil && m.cfg.Tun.Enabled {
		tun = "включён, " + m.cfg.Tun.Address
	}
	m.printf("\nnewvpn — клиент\nФайл: %s\n\n", m.path)
	m.printf(" 1  Сервер                %s\n", dash(m.cfg.Server))
	m.printf(" 2  SNI                   %s\n", dash(m.cfg.SNI))
	m.printf(" 3  Пароль                %s\n", pass)
	m.printf(" 4  Отпечаток             %s\n", dash(m.cfg.Fingerprint))
	m.printf(" 5  Закрепление ключа     %s\n", dash(m.cfg.Pin))
	m.printf(" 6  Файл CA               %s\n", dash(m.cfg.CAFile))
	m.printf(" 7  Не проверять сертификат  %s\n", insecure)
	m.printf(" 8  SOCKS                 %s\n", dash(m.cfg.SOCKS))
	m.printf(" 9  HTTP-прокси           %s\n", dash(m.cfg.HTTP))
	m.printf("10  TUN                   %s\n", tun)
	m.printf("11  Сохранить\n")
	m.printf("12  Подключиться\n")
	m.printf("13  Другой файл настроек\n")
	m.printf(" 0  Выход\n")
}

func (m *clientMenu) editPassword() bool {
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
		m.printf("Новый пароль: %s\n", p)
		return true
	}
	if len(s) < 12 {
		m.printf("Пароль короче 12 символов, не изменён.\n")
		return true
	}
	m.cfg.Password = s
	return true
}

func (m *clientMenu) editFingerprint() bool {
	m.printf("Отпечаток (%s) [%s]: ", strings.Join(config.Fingerprints(), ", "), m.cfg.Fingerprint)
	s, ok := m.line()
	if !ok {
		return false
	}
	if s == "" {
		return true
	}
	s = strings.ToLower(s)
	for _, name := range config.Fingerprints() {
		if s == name {
			m.cfg.Fingerprint = name
			return true
		}
	}
	m.printf("Неизвестный отпечаток, оставлено: %s\n", m.cfg.Fingerprint)
	return true
}

func (m *clientMenu) tunMenu() bool {
	if m.cfg.Tun == nil {
		cfg := config.NewClient()
		m.cfg.Tun = cfg.Tun
	}
	for {
		t := m.cfg.Tun
		state := "выключен"
		if t.Enabled {
			state = "включён"
		}
		m.printf("\nTUN: %s\n", state)
		m.printf(" 1  Включён   %s\n", state)
		m.printf(" 2  Адрес     %s\n", t.Address)
		m.printf(" 3  Адрес сервера в туннеле  %s\n", t.Peer)
		m.printf(" 4  MTU       %d\n", t.MTU)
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
			v, ok := m.edit("Адрес клиента", t.Address, false)
			if !ok {
				return false
			}
			t.Address = v
		case "3":
			v, ok := m.edit("Адрес сервера", t.Peer, false)
			if !ok {
				return false
			}
			t.Peer = v
		case "4":
			v, ok := m.editInt("MTU", t.MTU)
			if !ok {
				return false
			}
			t.MTU = v
		default:
			m.printf("Нет такого пункта: %s\n", choice)
		}
	}
}

func (m *clientMenu) save() {
	if err := config.SaveClient(m.path, m.cfg); err != nil {
		m.printf("Не удалось сохранить %s: %v\n", m.path, err)
		return
	}
	m.printf("Сохранено: %s\n", m.path)
}

func (m *clientMenu) connect() {
	cfg, err := config.PrepareClient(m.cfg)
	if err != nil {
		m.printf("Нет подключения: %v\n", err)
		return
	}
	m.cfg = cfg
	m.save()
	m.printf("Подключение. Ctrl+C возвращает в меню.\n")
	ctx, stop := cli.NotifyContext()
	err = client.Run(ctx, cfg, func(connected bool, message string) {
		m.printf("%s\n", message)
	})
	stop()
	if err != nil && err != context.Canceled {
		m.printf("Клиент остановился: %v\n", err)
	}
}

func (m *clientMenu) changePath() bool {
	v, ok := m.edit("Файл настроек", m.path, false)
	if !ok {
		return false
	}
	if v == "" || v == m.path {
		return true
	}
	m.path = v
	cfg, err := config.ReadClient(v)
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
