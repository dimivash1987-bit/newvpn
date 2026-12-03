package server

import (
	"bufio"
	"bytes"
	"embed"
	"io"
	"mime"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

//go:embed web/*
var siteFiles embed.FS

var faviconGIF = []byte{
	0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00,
	0x1c, 0x19, 0x15, 0xff, 0xff, 0xff, 0x21, 0xf9, 0x04, 0x01, 0x00, 0x00, 0x00,
	0x00, 0x2c, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02,
	0x44, 0x01, 0x00, 0x3b,
}

const notFoundPage = `<!DOCTYPE html><html lang="ru"><meta charset="utf-8"><title>Не найдено</title><body style="font:18px Georgia,serif;background:#f6f3ec;color:#1c1915;padding:4rem"><p>Такой страницы нет.</p><p><a href="/">На главную</a></p></body></html>`

func (s *Server) fallback(conn net.Conn, prefix []byte) {
	if !looksLikeHTTP(prefix) {
		writeHTTP(conn, http.StatusBadRequest, "text/html; charset=utf-8", []byte(notFoundPage), true)
		return
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	r := bufio.NewReader(io.LimitReader(io.MultiReader(bytes.NewReader(prefix), conn), 1<<20))
	req, err := http.ReadRequest(r)
	if err != nil {
		writeHTTP(conn, http.StatusBadRequest, "text/html; charset=utf-8", []byte(notFoundPage), true)
		return
	}
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		writeHTTP(conn, http.StatusMethodNotAllowed, "text/html; charset=utf-8", []byte(notFoundPage), true)
		return
	}
	body, ctype, code := lookup(s.siteDir, req.URL.Path)
	writeHTTP(conn, code, ctype, body, req.Method != http.MethodHead)
}

func writeHTTP(conn net.Conn, code int, ctype string, body []byte, writeBody bool) {
	if ctype == "" {
		ctype = "application/octet-stream"
	}
	var buf bytes.Buffer
	status := http.StatusText(code)
	if status == "" {
		status = "Error"
	}
	buf.WriteString("HTTP/1.1 ")
	buf.WriteString(itoa(code))
	buf.WriteByte(' ')
	buf.WriteString(status)
	buf.WriteString("\r\nDate: ")
	buf.WriteString(time.Now().UTC().Format(http.TimeFormat))
	buf.WriteString("\r\nContent-Type: ")
	buf.WriteString(ctype)
	buf.WriteString("\r\nContent-Length: ")
	buf.WriteString(itoa(len(body)))
	// Обычный статический ответ, без имени программы.
	buf.WriteString("\r\nServer: nginx\r\nConnection: close\r\n\r\n")
	_, _ = conn.Write(buf.Bytes())
	if writeBody && len(body) > 0 {
		_, _ = conn.Write(body)
	}
}

func lookup(dir, reqPath string) ([]byte, string, int) {
	if reqPath == "/favicon.ico" {
		return faviconGIF, "image/gif", http.StatusOK
	}
	if dir != "" {
		if b, c, ok := fromDir(dir, reqPath); ok {
			return b, c, http.StatusOK
		}
	}
	switch path.Clean(reqPath) {
	case "/", "/index.html":
		b, _ := siteFiles.ReadFile("web/index.html")
		return b, "text/html; charset=utf-8", http.StatusOK
	case "/about", "/about.html":
		b, _ := siteFiles.ReadFile("web/about.html")
		return b, "text/html; charset=utf-8", http.StatusOK
	case "/robots.txt":
		b, _ := siteFiles.ReadFile("web/robots.txt")
		return b, "text/plain; charset=utf-8", http.StatusOK
	default:
		return []byte(notFoundPage), "text/html; charset=utf-8", http.StatusNotFound
	}
}

func fromDir(root, reqPath string) ([]byte, string, bool) {
	rel := strings.TrimPrefix(path.Clean("/"+reqPath), "/")
	if rel == "" || rel == "." {
		rel = "index.html"
	}
	if rel == ".." || strings.HasPrefix(rel, "../") || strings.Contains(rel, "\\") {
		return nil, "", false
	}
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return nil, "", false
	}
	full := filepath.Join(rootAbs, filepath.FromSlash(rel))
	fullAbs, err := filepath.Abs(full)
	if err != nil {
		return nil, "", false
	}
	sep := string(os.PathSeparator)
	if fullAbs != rootAbs && !strings.HasPrefix(fullAbs, rootAbs+sep) {
		return nil, "", false
	}
	b, err := os.ReadFile(fullAbs)
	if err != nil {
		return nil, "", false
	}
	ctype := mime.TypeByExtension(filepath.Ext(fullAbs))
	if ctype == "" {
		ctype = "application/octet-stream"
	}
	return b, ctype, true
}

func looksLikeHTTP(prefix []byte) bool {
	if len(prefix) < 3 {
		return true
	}
	start := strings.ToUpper(string(prefix[:min(8, len(prefix))]))
	for _, method := range []string{"GET ", "POST", "HEAD", "PUT ", "DELETE", "OPTIONS", "PATCH", "CONNECT", "PRI "} {
		if strings.HasPrefix(start, method) || strings.HasPrefix(method, start) && len(prefix) < len(method) {
			return true
		}
	}
	return false
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [16]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
