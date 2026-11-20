package guard

import (
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sync"
)

// rotWriter пишет в файл и переименовывает его в .1 при превышении размера.
type rotWriter struct {
	mu   sync.Mutex
	path string
	max  int64
	f    *os.File
	size int64
}

func newRotWriter(path string, max int64) (*rotWriter, error) {
	w := &rotWriter{path: path, max: max}
	if err := w.open(); err != nil {
		return nil, err
	}
	return w, nil
}

func (w *rotWriter) open() error {
	if err := os.MkdirAll(filepath.Dir(w.path), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	fi, err := f.Stat()
	if err == nil {
		w.size = fi.Size()
	}
	w.f = f
	return nil
}

func (w *rotWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.size+int64(len(p)) > w.max {
		w.f.Close()
		_ = os.Remove(w.path + ".1")
		_ = os.Rename(w.path, w.path+".1")
		if err := w.open(); err != nil {
			return 0, err
		}
		w.size = 0
	}
	n, err := w.f.Write(p)
	w.size += int64(n)
	return n, err
}

// urlRe находит ссылки с путём или параметрами: в них обычно секретный токен.
var urlRe = regexp.MustCompile(`(?i)(https?://[^/\s"'<>]+)/[^\s"'<>]*`)

// emailRe находит адреса электронной почты (в названиях серверов): журналом удобно делиться, почта в нём не нужна.
var emailRe = regexp.MustCompile(`([\w.+-]{0,2})[\w.+-]*@([\w-]+(?:\.[\w-]+)+)`)

// redactWriter — страховка: что бы ни попало в журнал, пути и токены в ссылках заменяются на «…».
type redactWriter struct{ w io.Writer }

func (r redactWriter) Write(p []byte) (int, error) {
	clean := urlRe.ReplaceAll(p, []byte("$1/…"))
	clean = emailRe.ReplaceAll(clean, []byte("$1***@$2")) // названия серверов в подписках иногда содержат адрес почты
	if _, err := r.w.Write(clean); err != nil {
		return 0, err
	}
	return len(p), nil
}

// OpenLogger создаёт журнал с ротацией (2 МБ, один архив .1). Если tee == true, дублирует вывод в консоль.
// Полные ссылки (подписки, правил) в журнал не попадают.
func OpenLogger(path string, tee bool) *log.Logger {
	w, err := newRotWriter(path, 2<<20)
	var out io.Writer = os.Stderr
	if err == nil {
		out = w
		if tee {
			out = io.MultiWriter(os.Stdout, w)
		}
	}
	return log.New(redactWriter{out}, "", log.LstdFlags)
}

// Redact маскирует в тексте ссылки с путями и адреса почты (для показа журнала и диагностики).
func Redact(s string) string {
	s = urlRe.ReplaceAllString(s, "$1/…")
	return emailRe.ReplaceAllString(s, "$1***@$2")
}
