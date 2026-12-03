package setup

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"
)

type console struct {
	in  *bufio.Reader
	out io.Writer
}

func newConsole(in io.Reader, out io.Writer) console {
	return console{in: bufio.NewReader(in), out: out}
}

func (c console) line() (string, bool) {
	s, err := c.in.ReadString('\n')
	s = strings.TrimSpace(s)
	if err != nil && s == "" {
		return "", false
	}
	return s, true
}

func (c console) printf(format string, args ...any) {
	fmt.Fprintf(c.out, format, args...)
}

func (c console) edit(title, current string, clearable bool) (string, bool) {
	hint := current
	if hint == "" {
		hint = "пусто"
	}
	c.printf("%s [%s]: ", title, hint)
	s, ok := c.line()
	if !ok {
		return current, false
	}
	if s == "" {
		return current, true
	}
	if clearable && s == "-" {
		return "", true
	}
	return s, true
}

func (c console) editBool(title string, current bool) (bool, bool) {
	word := "нет"
	if current {
		word = "да"
	}
	c.printf("%s [%s] (да/нет): ", title, word)
	s, ok := c.line()
	if !ok {
		return current, false
	}
	switch strings.ToLower(s) {
	case "", word:
		return current, true
	case "да", "д", "y", "yes", "1", "true":
		return true, true
	case "нет", "н", "n", "no", "0", "false":
		return false, true
	default:
		c.printf("Ожидалось да или нет, оставлено: %s\n", word)
		return current, true
	}
}

func (c console) editInt(title string, current int) (int, bool) {
	c.printf("%s [%d]: ", title, current)
	s, ok := c.line()
	if !ok {
		return current, false
	}
	if s == "" {
		return current, true
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 576 || n > 9000 {
		c.printf("MTU должен быть числом от 576 до 9000\n")
		return current, true
	}
	return n, true
}

func (c console) confirm(question string) bool {
	c.printf("%s [да/нет]: ", question)
	s, ok := c.line()
	if !ok {
		return false
	}
	switch strings.ToLower(s) {
	case "да", "д", "y", "yes":
		return true
	default:
		return false
	}
}

func dash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "—"
	}
	return s
}
