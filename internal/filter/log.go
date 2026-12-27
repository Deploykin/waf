package filter

import (
	"encoding/json"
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
	limits  limiter
	dropped int64
}

func NewLog(out io.Writer) *Log {
	return &Log{out: out, limits: newLimiter(linesPerSecond, clientLinesPerSecond)}
}

// limiter lets through so many a second, and only a part of them from one client.
type limiter struct {
	all, each int
	second    int64
	total     int
	clients   map[string]int
}

func newLimiter(all, each int) limiter {
	return limiter{all: all, each: each, clients: map[string]int{}}
}

func (l *limiter) allows(client string, now time.Time) bool {
	if now.Unix() != l.second {
		l.second, l.total = now.Unix(), 0
		clear(l.clients)
	}
	if l.total >= l.all || l.clients[client] >= l.each {
		return false
	}
	l.total++
	l.clients[client]++
	return true
}

// What became of a request. The panel shows each of these in its own way.
type outcome string

const (
	blocked   outcome = "block"
	watched   outcome = "watch"
	unchecked outcome = "check"
	letIn     outcome = "pass"
	banned    outcome = "ban"
)

type event struct {
	client, site, host, code string
	id                       int
	outcome                  outcome
	ban                      bool
	method, path             string
}

// The name of the browser check where a rule would be.
const browser = "browser"

// kept is a copy to hold on to: what came with a request keeps all of it in the memory.
func (e event) kept() event {
	e.client, e.site, e.host = strings.Clone(cut(e.client, 64)), strings.Clone(cut(e.site, 64)), strings.Clone(cut(e.host, 255))
	e.method, e.path = strings.Clone(cut(e.method, 16)), strings.Clone(cut(e.path, 256))
	return e
}

func (l *Log) write(e event) { l.repeat(e, 1) }

func (l *Log) repeat(e event, times int) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()

	if !l.limits.allows(e.client, now) {
		l.dropped++
		return
	}
	l.line(e, times, now)
}

// append is for the events that are already counted together, so no limit cuts them.
func (l *Log) append(e event, times int, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.line(e, times, now)
}

func (l *Log) line(e event, times int, now time.Time) {
	status, ban, repeats := "pass", 0, ""
	if e.outcome == blocked || e.outcome == unchecked {
		status = "403"
	}
	if e.outcome == banned {
		status = "429"
	}
	if e.ban {
		ban = 1
	}
	if times > 1 {
		repeats = " times=" + strconv.Itoa(times)
	}
	_, _ = fmt.Fprintf(l.out, "%s [%s] action=%s ban=%d site=%s host=%s rule=%s hit=%d status=%s%s %s\n",
		word(e.client), now.UTC().Format(time.RFC3339), e.outcome, ban, word(e.site), word(e.host), e.code, e.id, status, repeats,
		strconv.QuoteToASCII(cut(e.method, 16)+" "+cut(e.path, 1024)))
}

// tally writes how many visitors a page has checked since the last such line.
func (l *Log) tally(p page, t tally, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = fmt.Fprintf(l.out, "@tally [%s] site=%s auto=%d button=%d failed=%d %s\n",
		now.UTC().Format(time.RFC3339), word(p.site), t.auto, t.button, t.failed, strconv.QuoteToASCII(p.path))
}

// record writes what the panel shows as it is: who went over the limit, and how many requests came.
func (l *Log) record(kind string, value any, now time.Time) {
	line, err := json.Marshal(value)
	if err != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = fmt.Fprintf(l.out, "@%s [%s] %s\n", kind, now.UTC().Format(time.RFC3339), line)
}

func (l *Log) drop() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.dropped++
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
