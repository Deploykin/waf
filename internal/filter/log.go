package filter

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	linesPerSecond       = 100
	clientLinesPerSecond = 5
)

// Log writes one line per event in the shape both Fail2Ban and the panel read.
// A flood is cut to linesPerSecond so that it cannot fill the disk, and one
// client to clientLinesPerSecond so that it cannot hide the others from a ban.
type Log struct {
	mu      sync.Mutex
	out     io.Writer
	second  int64
	written int
	clients map[string]int
	dropped int64
}

func NewLog(out io.Writer) *Log { return &Log{out: out, clients: map[string]int{}} }

type event struct {
	client, site, host, code string
	id                       int
	blocked, ban             bool
	method, path             string
}

func (l *Log) write(e event) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()

	if now.Unix() != l.second {
		l.second, l.written = now.Unix(), 0
		clear(l.clients)
	}
	if l.written >= linesPerSecond || l.clients[e.client] >= clientLinesPerSecond {
		l.dropped++
		return
	}
	l.written++
	l.clients[e.client]++

	action, status := "watch", "pass"
	if e.blocked {
		action, status = "block", "403"
	}
	ban := 0
	if e.ban {
		ban = 1
	}
	_, _ = fmt.Fprintf(l.out, "%s [%s] action=%s ban=%d site=%s host=%s rule=%s hit=%d status=%s %s\n",
		word(e.client), now.UTC().Format(time.RFC3339), action, ban, word(e.site), word(e.host), e.code, e.id, status,
		strconv.QuoteToASCII(e.method+" "+cut(e.path, 1024)))
}

func (l *Log) Dropped() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.dropped
}

// word keeps a value sent by the visitor from spilling into the next field.
func word(value string) string {
	value = strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', strings.ContainsRune(".:-_[]", r):
			return r
		}
		return '_'
	}, cut(value, 255))
	if value == "" {
		return "-"
	}
	return value
}

func cut(value string, limit int) string {
	if len(value) > limit {
		return value[:limit]
	}
	return value
}
