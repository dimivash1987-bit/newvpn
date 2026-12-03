package tunnel

import (
	"io"
	"os"
	"sync"
	"time"
)

// byteBuf — очередь байтов. Запись из демультиплексора не блокируется:
// при переполнении поток сбрасывается, остальные продолжают работать.
type byteBuf struct {
	mu       sync.Mutex
	cond     *sync.Cond
	chunks   [][]byte
	cur      []byte
	size     int
	max      int
	closed   bool
	err      error
	deadline time.Time
}

func newBuf(max int) *byteBuf {
	b := &byteBuf{max: max}
	b.cond = sync.NewCond(&b.mu)
	return b
}

func (b *byteBuf) put(p []byte) bool {
	if len(p) == 0 {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || b.size+len(p) > b.max {
		return false
	}
	cp := make([]byte, len(p))
	copy(cp, p)
	b.chunks = append(b.chunks, cp)
	b.size += len(p)
	b.cond.Signal()
	return true
}

func (b *byteBuf) closeWith(err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	b.closed = true
	b.err = err
	b.cond.Broadcast()
}

func (b *byteBuf) setDeadline(t time.Time) {
	b.mu.Lock()
	b.deadline = t
	b.cond.Broadcast()
	b.mu.Unlock()
}

func (b *byteBuf) Read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for {
		if n, ok := b.take(p); ok {
			return n, nil
		}
		if b.closed {
			if b.err != nil {
				return 0, b.err
			}
			return 0, io.EOF
		}
		if !b.deadline.IsZero() && !time.Now().Before(b.deadline) {
			return 0, os.ErrDeadlineExceeded
		}
		if b.deadline.IsZero() {
			b.cond.Wait()
			continue
		}
		d := time.Until(b.deadline)
		timer := time.AfterFunc(d, func() { b.cond.Broadcast() })
		b.cond.Wait()
		timer.Stop()
	}
}

func (b *byteBuf) take(p []byte) (int, bool) {
	if len(b.cur) == 0 {
		if len(b.chunks) == 0 {
			return 0, false
		}
		b.cur = b.chunks[0]
		b.chunks[0] = nil
		b.chunks = b.chunks[1:]
	}
	n := copy(p, b.cur)
	b.cur = b.cur[n:]
	b.size -= n
	return n, true
}
