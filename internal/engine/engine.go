// Package engine runs one request through Coraza and through a second look of
// our own, and names the rules it broke. What to do about it is not decided here.
package engine

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/corazawaf/coraza/v3"
)

// Rules the scan of the body answers for, by the name the panel knows them under.
const (
	Livewire    = "livewire"
	ReactFlight = "react-flight"
	PhpUpload   = "php-upload"
	Php2Shell   = "php2shell"
)

// nginx gives an answer two seconds; what the rules have not said by now is not waited for.
const patience = time.Second

type Engine struct {
	// Version is the start of the SHA-1 of the rules file; the panel counts it the same way.
	Version string

	waf coraza.WAF
}

type Match struct {
	Code string
	ID   int
	// Found is empty for what only the scan of the body has seen.
	Found Finding
}

func Load(file string) (*Engine, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	return New(string(raw))
}

func New(directives string) (*Engine, error) {
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(directives))
	if err != nil {
		return nil, fmt.Errorf("rules: %w", err)
	}
	sum := sha1.Sum([]byte(directives))
	return &Engine{Version: hex.EncodeToString(sum[:])[:12], waf: waf}, nil
}

// Inspect gives the rules the first limit bytes of the body and scans all of it
// for the exploits. The scan comes first and never waits for the rules: a body
// that takes them long must not carry an exploit through. complete is false
// when the rules had no time to finish. release is called once they are done
// with the memory, and that may be later than the answer. look sees the same
// first bytes and must not keep them.
func (e *Engine) Inspect(r *http.Request, client, host string, limit int64, name func(id int) (string, bool), look func(head []byte), release func()) (matches []Match, complete bool) {
	head, _ := io.ReadAll(io.LimitReader(r.Body, limit))
	look(head)
	matches = Exploits(r, head)

	done := make(chan []Match, 1)
	go func() {
		defer release()
		done <- e.run(r, client, host, head)
	}()

	timer := time.NewTimer(patience)
	defer timer.Stop()
	select {
	case <-timer.C:
		return matches, false
	case rules := <-done:
		for _, match := range rules {
			if code, ok := name(match.ID); ok {
				match.Code = code
				matches = add(matches, match)
			}
		}
	}
	slices.SortFunc(matches, func(a, b Match) int { return strings.Compare(a.Code, b.Code) })
	return matches, true
}

// Exploits is the part that costs next to nothing, whatever the size of the body.
func Exploits(r *http.Request, head []byte) (matches []Match) {
	for _, code := range Scan(r, head) {
		matches = add(matches, Match{Code: code})
	}
	return matches
}

// add keeps one match per rule, the one that names the line of the rules file if there is such.
func add(matches []Match, match Match) []Match {
	for i := range matches {
		if matches[i].Code == match.Code {
			if matches[i].ID == 0 {
				matches[i] = match
			}
			return matches
		}
	}
	return append(matches, match)
}

func (e *Engine) run(r *http.Request, client, host string, body []byte) (matched []Match) {
	// A crash of the parser on odd input must not take the site down with it.
	defer func() {
		if recover() != nil {
			matched = nil
		}
	}()

	tx := e.waf.NewTransaction()
	defer tx.Close()

	tx.ProcessConnection(client, 0, "", 0)
	tx.ProcessURI(r.RequestURI, r.Method, r.Proto)
	tx.SetServerName(host)
	tx.AddRequestHeader("Host", host)
	for name, values := range r.Header {
		for _, value := range values {
			tx.AddRequestHeader(name, value)
		}
	}
	tx.ProcessRequestHeaders()
	if _, _, err := tx.WriteRequestBody(body); err == nil {
		_, _ = tx.ProcessRequestBody()
	}
	for _, rule := range tx.MatchedRules() {
		matched = append(matched, Match{ID: rule.Rule().ID(), Found: find(r, rule)})
	}
	return matched
}
