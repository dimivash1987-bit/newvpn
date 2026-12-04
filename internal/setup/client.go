package setup

import (
	"context"
	"fmt"
	"io"
	"os"
	"strconv"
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
	path     string
	settings config.Settings
}

func newClientMenu(in io.Reader, out io.Writer, path string) *clientMenu {
	m := &clientMenu{console: newConsole(in, out), path: path, settings: config.NewSettings()}
	settings, err := config.ReadSettings(path)
	if err == nil {
		m.settings = settings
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
			if !m.serversMenu() {
				return
			}
		case "2":
			ep := m.settings.CurrentEndpoint()
			v, ok := m.edit("Адрес этого сервера host:port", ep.Address, false)
			if !ok {
				return
			}
			ep.Address = v
			m.settings.SetCurrent(ep)
		case "3":
			if !m.editPassword() {
				return
			}
		case "4":
			ep := m.settings.CurrentEndpoint()
			v, ok := m.editBool("Режим TUN этого сервера", ep.Tun)
			if !ok {
				return
			}
			ep.Tun = v
			m.settings.SetCurrent(ep)
		case "5":
			m.save()
		case "6":
			m.connect()
		case "7":
			if !m.changePath() {
				return
			}
		default:
			m.printf("Нет такого пункта: %s\n", choice)
		}
	}
}

func (m *clientMenu) render() {
	ep := m.settings.CurrentEndpoint()
	pass := "не задан"
	if ep.Password != "" {
		pass = fmt.Sprintf("задан, %d символов", len(ep.Password))
	}
	tun := "выключен"
	if ep.Tun {
		tun = "включён"
	}
	addr := ep.Address
	if addr == "" {
		addr = "без адреса"
	}
	m.printf("\nnewvpn — клиент\nФайл: %s\n", m.path)
	m.printf("Выбран сервер %d из %d: %s\n\n", m.settings.Current+1, len(m.settings.Servers), addr)
	m.printf(" 1  Список серверов\n")
	m.printf(" 2  Адрес этого сервера   %s\n", dash(ep.Address))
	m.printf(" 3  Пароль этого сервера  %s\n", pass)
	m.printf(" 4  Режим TUN             %s\n", tun)
	m.printf(" 5  Сохранить\n")
	m.printf(" 6  Подключиться\n")
	m.printf(" 7  Другой файл настроек\n")
	m.printf(" 0  Выход\n")
}

func (m *clientMenu) serversMenu() bool {
	for {
		m.printf("\nСерверы. У каждого свои адрес, пароль и TUN.\n")
		for i, ep := range m.settings.Servers {
			mark := " "
			if i == m.settings.Current {
				mark = "*"
			}
			addr := ep.Address
			if addr == "" {
				addr = "без адреса"
			}
			mode := "прокси"
			if ep.Tun {
				mode = "TUN"
			}
			pass := "пароль не задан"
			if ep.Password != "" {
				pass = "пароль задан"
			}
			m.printf("%s%2d  %s   %s, %s\n", mark, i+1, addr, mode, pass)
		}
		m.printf(" +  Добавить\n -  Удалить выбранный\n 0  Назад\nКоманда: ")
		choice, ok := m.line()
		if !ok {
			return false
		}
		switch choice {
		case "0":
			return true
		case "+", "a", "д", "добавить":
			m.settings.Add()
		case "-", "d", "у", "удалить":
			m.settings.DeleteCurrent()
		default:
			n, err := strconv.Atoi(choice)
			if err != nil || n < 1 || n > len(m.settings.Servers) {
				m.printf("Нет такого пункта: %s\n", choice)
				continue
			}
			m.settings.Select(n - 1)
		}
	}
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
		ep := m.settings.CurrentEndpoint()
		ep.Password = p
		m.settings.SetCurrent(ep)
		m.printf("Новый пароль: %s\n", p)
		return true
	}
	if len(s) < 12 {
		m.printf("Пароль короче 12 символов, не изменён.\n")
		return true
	}
	ep := m.settings.CurrentEndpoint()
	ep.Password = s
	m.settings.SetCurrent(ep)
	return true
}

func (m *clientMenu) save() {
	if err := config.SaveSettings(m.path, m.settings); err != nil {
		m.printf("Не удалось сохранить %s: %v\n", m.path, err)
		return
	}
	m.printf("Сохранено: %s\n", m.path)
}

func (m *clientMenu) connect() {
	cfg, err := config.PrepareClient(m.settings.Active())
	if err != nil {
		m.printf("Нет подключения: %v\n", err)
		return
	}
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
	settings, err := config.ReadSettings(v)
	if err == nil {
		m.settings = settings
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
