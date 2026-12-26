package filter

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Deploykin/waf/internal/engine"
)

const (
	bodyKept    = 4 << 10
	uriKept     = 2 << 10
	headerKept  = 512
	headersKept = 40
	partsKept   = 30
	partKept    = 200
	aroundKept  = 120
	valueMasked = 64 << 10

	recordsPerSecond       = 20
	clientRecordsPerSecond = 5
	recordsFile            = 10 << 20
)

// Requests keeps the requests that broke a rule, secrets left out, until the
// panel takes them. It holds no file open: the panel takes the file away whole.
type Requests struct {
	name string

	mu     sync.Mutex
	limits limiter
}

func NewRequests(name string) *Requests {
	return &Requests{name: name, limits: newLimiter(recordsPerSecond, clientRecordsPerSecond)}
}

// Clear forgets what has not been taken.
func (r *Requests) Clear() {
	r.mu.Lock()
	defer r.mu.Unlock()
	// Together with what was rotated, and what the panel has set aside but not carried off.
	files, _ := filepath.Glob(r.name + "*")
	for _, file := range files {
		_ = os.Remove(file)
	}
}

// write is called for every request and keeps those that broke a rule.
func (r *Requests) write(q request) {
	now := time.Now()
	if len(q.draft.broken) == 0 || !r.allows(q.client, now) {
		return
	}
	t := q.trace(now)
	var line bytes.Buffer
	// The panel takes a few of each kind and of each address without reading the rest.
	kind := sha256.Sum256([]byte(t.IP + " " + t.Site + " " + t.Request))
	line.WriteString(hex.EncodeToString(kind[:6]) + "\t" + word(t.IP) + "\t")
	encoder := json.NewEncoder(&line)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(t) != nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if info, err := os.Stat(r.name); err == nil && info.Size()+int64(line.Len()) > recordsFile {
		_ = os.Rename(r.name, r.name+".1")
	}
	file, err := os.OpenFile(r.name, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_, _ = file.Write(line.Bytes())
	_ = file.Close()
}

func (r *Requests) allows(client string, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.limits.allows(client, now)
}

// draft is what has to be remembered while a request is on its way through the
// filter. All the work is left for the few that turn out to be worth keeping.
type draft struct {
	head   []byte
	broken []brokenRule
	// What the filter answered itself. Zero when the answer is left to the site.
	status int
}

type witness struct {
	http.ResponseWriter
	draft *draft
}

func (w *witness) WriteHeader(status int) {
	w.draft.status = status
	w.ResponseWriter.WriteHeader(status)
}

type brokenRule struct {
	engine.Match
	what outcome
}

func (d *draft) note(what outcome, matches ...engine.Match) {
	if d == nil {
		return
	}
	for _, match := range matches {
		d.broken = append(d.broken, brokenRule{match, what})
	}
}

// trace is one request the way the journal shows it.
type trace struct {
	ID   string `json:"id"`
	At   string `json:"at"`
	IP   string `json:"ip"`
	Site string `json:"site"`
	Host string `json:"host"`
	// Request is spelled the way the event log spells it, so that the two can be matched.
	Request string `json:"request"`
	Scheme  string `json:"scheme"`
	Method  string `json:"method"`
	URI     string `json:"uri"`
	// Sent is the length of the address in an access log of nginx: together with
	// the path it finds the answer of the site there.
	Sent    int       `json:"sent"`
	Action  outcome   `json:"action"`
	Status  int       `json:"status,omitempty"`
	Rules   []broken  `json:"rules"`
	Headers []header  `json:"headers"`
	Body    *contents `json:"body,omitempty"`
}

type broken struct {
	Code   string  `json:"code"`
	Hit    int     `json:"hit"`
	Action outcome `json:"action"`
	Place  string  `json:"place,omitempty"`
	Field  string  `json:"field,omitempty"`
	Text   string  `json:"text,omitempty"`
	Match  string  `json:"match,omitempty"`
}

type header struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Hidden bool   `json:"hidden,omitempty"`
}

type contents struct {
	Type   string `json:"type"`
	Size   int64  `json:"size"`
	Text   string `json:"text,omitempty"`
	Cut    bool   `json:"cut,omitempty"`
	Binary bool   `json:"binary,omitempty"`
	Parts  []part `json:"parts,omitempty"`
}

type part struct {
	Name   string `json:"name"`
	Value  string `json:"value,omitempty"`
	File   string `json:"file,omitempty"`
	Type   string `json:"type,omitempty"`
	Hidden bool   `json:"hidden,omitempty"`
}

func (b brokenRule) shown() broken {
	found := b.Found
	shown := broken{Code: b.Code, Hit: b.ID, Action: b.what, Place: found.Place, Field: printable(found.Field)}
	if !isSecret(found.Field) && !strings.EqualFold(found.Field, "cookie") {
		shown.Text, shown.Match = fragment(found)
	}
	return shown
}

// fragment is the hit with a little of what stands around it. A name may stand
// far before its value, so the value is cleaned whole and only then cut.
func fragment(found engine.Finding) (text, hit string) {
	hit = printable(found.Hit)
	if len(found.Value) > valueMasked {
		return mask(hit), ""
	}
	value := mask(printable(found.Value))
	at := strings.Index(value, hit)
	if at < 0 {
		at, hit = 0, ""
	}
	from, to := max(at-aroundKept, 0), min(at+len(hit)+aroundKept, len(value))
	text = printable(value[from:to])
	if from > 0 {
		text = "…" + text
	}
	if to < len(value) {
		text += "…"
	}
	return text, hit
}

var severity = map[outcome]int{watched: 1, letIn: 2, unchecked: 3, blocked: 4}

func (q request) trace(at time.Time) trace {
	t := trace{
		ID:      random(8),
		At:      at.UTC().Format(time.RFC3339Nano),
		IP:      q.client,
		Site:    word(q.site),
		Host:    word(q.host),
		Request: strconv.QuoteToASCII(cut(q.Method, 16) + " " + cut(q.path, 1024)),
		Scheme:  "http",
		Method:  printable(cut(q.Method, 16)),
		URI:     mask(printable(cut(q.RequestURI, uriKept))),
		Sent:    logged(q.RequestURI),
		Headers: headers(q),
		Body:    describe(q.Request, q.draft.head),
		Status:  q.draft.status,
	}
	if q.secure {
		t.Scheme = "https"
	}
	for _, rule := range q.draft.broken {
		t.Rules = append(t.Rules, rule.shown())
		// What happened to the request is what the strictest of the rules did.
		if severity[rule.what] > severity[t.Action] {
			t.Action = rule.what
		}
	}
	return t
}

// logged is how long nginx writes the address in an access log.
func logged(uri string) (size int) {
	for i := 0; i < len(uri); i++ {
		if size++; uri[i] < 32 || uri[i] > 126 || uri[i] == '"' || uri[i] == '\\' {
			size += 3
		}
	}
	return size
}

func headers(q request) []header {
	list := []header{{Name: "Host", Value: printable(cut(q.host, headerKept))}}
	for name, values := range q.Header {
		if strings.HasPrefix(name, "X-Deploykin-") {
			continue
		}
		h := header{Name: printable(cut(name, partKept))}
		switch {
		case name == "Cookie":
			// The names tell what the visitor has, the values would let anybody in.
			h.Hidden, h.Value = true, cookieNames(strings.Join(values, "; "))
		case isSecret(name):
			h.Hidden = true
		default:
			h.Value = mask(printable(cut(strings.Join(values, ", "), headerKept)))
		}
		list = append(list, h)
	}
	slices.SortFunc(list[1:], func(a, b header) int { return strings.Compare(a.Name, b.Name) })
	return list[:min(len(list), headersKept)]
}

func cookieNames(cookies string) string {
	names := []string{}
	for _, cookie := range strings.Split(cookies, ";") {
		if name, _, ok := strings.Cut(strings.TrimSpace(cookie), "="); ok && name != "" {
			names = append(names, printable(cut(name, 64)))
		}
	}
	return cut(strings.Join(names, ", "), headerKept)
}

func describe(r *http.Request, head []byte) *contents {
	kind := r.Header.Get("Content-Type")
	c := &contents{Type: printable(cut(kind, headerKept)), Size: max(r.ContentLength, int64(len(head)))}
	if c.Size == 0 {
		return nil
	}
	if media, params, err := mime.ParseMediaType(kind); err == nil && strings.HasPrefix(media, "multipart/") {
		if c.Parts, c.Cut = parts(head, params["boundary"]); len(c.Parts) > 0 {
			return c
		}
	}
	text := head[:min(len(head), bodyKept)]
	c.Cut = int64(len(text)) < c.Size
	if r.Header.Get("Content-Encoding") != "" || isBinary(text) {
		c.Binary, c.Cut = true, false
		return c
	}
	c.Text = maskParts(mask(printable(string(text))))
	return c
}

func isBinary(text []byte) bool {
	odd := 0
	for i := 0; i < len(text); {
		r, size := utf8.DecodeRune(text[i:])
		if r == 0 {
			return true
		}
		if r == utf8.RuneError && size == 1 || r < 32 && r != '\n' && r != '\r' && r != '\t' {
			odd++
		}
		i += size
	}
	return odd > 2+len(text)/20
}

// parts lists the fields of a form. The contents of files stay out: these are documents and photos of people.
func parts(head []byte, boundary string) (list []part, more bool) {
	if boundary == "" {
		return nil, false
	}
	reader := multipart.NewReader(bytes.NewReader(head), boundary)
	for {
		p, err := reader.NextRawPart()
		if err != nil {
			return list, err != io.EOF
		}
		if len(list) == partsKept {
			return list, true
		}
		// FileName would drop the folders, and they may be the attack.
		_, params, _ := mime.ParseMediaType(p.Header.Get("Content-Disposition"))
		file, isFile := params["filename"]
		item := part{Name: printable(cut(p.FormName(), partKept)), File: printable(cut(file, partKept))}
		if isFile {
			item.Type = printable(cut(p.Header.Get("Content-Type"), partKept))
			list = append(list, item)
			continue
		}
		if isSecret(item.Name) {
			item.Hidden = true
			list = append(list, item)
			continue
		}
		value, _ := io.ReadAll(io.LimitReader(p, partKept+1))
		if isBinary(value) {
			item.Hidden = true
		} else if item.Value = mask(printable(cut(string(value), partKept))); len(value) > partKept {
			item.Value += "…"
		}
		list = append(list, item)
	}
}

// maskParts is for a form too broken to be read as one, but clear enough to give a secret away.
func maskParts(text string) string {
	if !strings.Contains(strings.ToLower(text), "content-disposition") {
		return text
	}
	lines, secret, inside := strings.Split(text, "\n"), false, false
	for i, line := range lines {
		bare := strings.TrimSpace(line)
		switch lower := strings.ToLower(bare); {
		case strings.HasPrefix(bare, "--"):
			secret, inside = false, false
		case strings.HasPrefix(lower, "content-disposition"):
			secret, inside = isSecret(lower) || strings.Contains(lower, "filename"), false
		case bare == "" && !inside:
			inside = true
		case inside && secret:
			lines[i] = hidden
		}
	}
	return strings.Join(lines, "\n")
}

// printable copies the text, so that a short piece does not keep a long request in the memory.
func printable(text string) string { return strings.Clone(strings.ToValidUTF8(text, "\uFFFD")) }
