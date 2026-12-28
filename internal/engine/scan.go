package engine

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"regexp"
	"strings"
)

const unzipLimit = 8 << 20

// scan looks for the exploits themselves in a body of any size, holding none of
// it. The body is split the way PHP and React split it: whatever a general
// parser gives up on (too many arguments, a wrong type, padding) is still read.
type scan struct {
	readers []reader
}

type reader interface {
	read(chunk []byte)
	end()
	found() []string
}

func newScan(r *http.Request) *scan {
	kind := strings.ToLower(strings.Join(r.Header.Values("Content-Type"), ","))

	s := &scan{readers: []reader{&jsonReader{}, &flightReader{}}}
	if strings.Contains(kind, "multipart") {
		s.readers = append(s.readers, &partsReader{})
	}
	if strings.Contains(kind, "urlencoded") {
		s.readers = append(s.readers, &formReader{}, &decoded{to: &flightReader{}})
	}
	return s
}

func (s *scan) Write(chunk []byte) (int, error) {
	for _, reader := range s.readers {
		reader.read(chunk)
	}
	return len(chunk), nil
}

func (s *scan) end() []string {
	codes := []string{}
	for _, reader := range s.readers {
		reader.end()
		codes = append(codes, reader.found()...)
	}
	return codes
}

// Scan reads the rest of the body, the head of which may be in memory already.
func Scan(r *http.Request, head []byte) []string {
	s := newScan(r)
	_, _ = s.Write(head)
	buffer := make([]byte, 32<<10)
	_, _ = io.CopyBuffer(struct{ io.Writer }{s}, struct{ io.Reader }{r.Body}, buffer)
	codes := s.end()

	// PHP adds the query to the fields of the form.
	if _, query, ok := strings.Cut(r.RequestURI, "?"); ok {
		q := &formReader{}
		q.read([]byte(query))
		q.end()
		codes = append(codes, q.found()...)
	}

	if strings.Contains(strings.ToLower(r.Header.Get("Content-Encoding")), "gzip") {
		if z, err := gzip.NewReader(bytes.NewReader(head)); err == nil {
			s := newScan(r)
			_, _ = io.CopyBuffer(struct{ io.Writer }{s}, io.LimitReader(z, unzipLimit), buffer)
			codes = append(codes, s.end()...)
		}
	}
	return codes
}

// Short names Livewire gives to the types it can restore. One of them next to
// a class name inside "updates" is the attack.
var synths = map[string]bool{
	"arr": true, "cbn": true, "clctn": true, "elcl": true, "elcln": true, "elmdl": true, "enm": true, "fil": true,
	"float": true, "form": true, "int": true, "mdl": true, "std": true, "str": true, "wrbl": true,
}

// name keeps a short name and only counts a long one.
type name struct {
	text [12]byte
	size int
}

func (n *name) add(c byte) {
	if n.size < len(n.text) {
		n.text[n.size] = c
	}
	if n.size <= len(n.text) {
		n.size++
	}
}

func (n *name) is(text string) bool {
	return n.size == len(text) && string(n.text[:n.size]) == text
}

func (n *name) long() bool { return n.size > len(n.text) }

// word is a value without what surrounds it: Laravel trims values on the way in,
// so " clctn" reaches Livewire as "clctn".
type word struct {
	name
	ended, broken bool
}

func (w *word) add(c byte) {
	switch {
	case c == 0 || w.broken:
	case !alphanumeric(c):
		w.ended = w.size > 0
	case w.ended:
		w.broken = true
	default:
		w.name.add(c)
		w.broken = w.long()
	}
}

func (w *word) isSynth() bool {
	return !w.broken && w.size <= len(w.text) && synths[string(w.text[:w.size])]
}

func alphanumeric(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// escapes undoes the backslash sequences of a JSON string. Anything beyond ASCII comes out as 0xff.
type escapes struct {
	slash bool
	hex   int
	code  int
}

func (e *escapes) next(c byte) (byte, bool) {
	switch {
	case e.hex > 0:
		digit, _ := unhex(c)
		e.code = e.code<<4 | int(digit)
		e.hex--
		if e.hex > 0 {
			return 0, false
		}
		if e.code > 0x7f {
			return 0xff, true
		}
		return byte(e.code), true
	case e.slash:
		e.slash = false
		if c == 'u' {
			e.hex, e.code = 4, 0
			return 0, false
		}
		if strings.IndexByte("bfnrt", c) >= 0 {
			return ' ', true
		}
		return c, true
	case c == '\\':
		e.slash = true
		return 0, false
	}
	return c, true
}

func (e *escapes) pending() bool { return e.slash || e.hex > 0 }

func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// PHP refuses JSON nested deeper than 512.
const maxDepth = 1024

// jsonReader finds [value, {"s": "clctn", ...}] anywhere under "updates".
type jsonReader struct {
	started, over, hit bool

	levels []level
	quoted bool
	escapes
	name name
	word word
}

type level struct {
	object          bool
	naming          bool // the next string is the name of a member
	updates, second bool
	index           int
	name            name
}

func (j *jsonReader) read(chunk []byte) {
	for i := 0; i < len(chunk) && !j.over; i++ {
		c := chunk[i]
		// UTF-16 of plain Latin text is the same text with zeros in between.
		if c == 0 {
			continue
		}
		if !j.started {
			switch {
			case c == '{' || c == '[':
				j.started = true
			case c > ' ' && c < 0x80:
				j.over = true
				return
			default:
				continue
			}
		}
		if j.quoted {
			if c == '"' && !j.pending() {
				j.quoted = false
				j.endString()
			} else if j.name.long() && j.word.broken && !j.pending() && c != '\\' {
				// Nothing in this string matters any more: straight to where it may end.
				for i+1 < len(chunk) && chunk[i+1] != '"' && chunk[i+1] != '\\' {
					i++
				}
			} else if c, ok := j.next(c); ok {
				j.name.add(c)
				j.word.add(c)
			}
			continue
		}
		switch c {
		case '"':
			j.quoted, j.escapes, j.name, j.word = true, escapes{}, name{}, word{}
		case '{', '[':
			j.open(c == '{')
		case '}', ']':
			if len(j.levels) > 0 {
				j.levels = j.levels[:len(j.levels)-1]
			}
		case ',':
			if top := j.top(); top != nil {
				top.index++
				top.naming = top.object
			}
		}
	}
}

func (j *jsonReader) top() *level {
	if len(j.levels) == 0 {
		return nil
	}
	return &j.levels[len(j.levels)-1]
}

func (j *jsonReader) open(object bool) {
	if len(j.levels) == maxDepth {
		j.over = true
		return
	}
	next := level{object: object, naming: object}
	if top := j.top(); top != nil {
		next.updates = top.updates || top.object && top.name.is("updates")
		// PHP makes the same array of [x, {...}] and {"0": x, "1": {...}}.
		next.second = top.object && top.name.is("1") || !top.object && top.index == 1
	}
	j.levels = append(j.levels, next)
}

func (j *jsonReader) endString() {
	top := j.top()
	if top == nil || !top.object {
		return
	}
	if top.naming {
		top.naming, top.name = false, j.name
		return
	}
	if top.updates && top.second && top.name.is("s") && j.word.isSynth() {
		j.hit, j.over = true, true
	}
}

func (j *jsonReader) end() {}

func (j *jsonReader) found() []string {
	if j.hit {
		return []string{Livewire}
	}
	return nil
}

// path follows a name like components[0][updates][a][1][s] and tells whether it
// ends in the type of a value inside "updates". PHP drops what follows the last bracket.
type path struct {
	inside, updates, last, tuple bool
	group                        name
}

func (p *path) add(c byte) {
	switch {
	case p.inside && c == ']':
		p.inside = false
		p.last = p.updates && p.group.is("s")
		p.updates = p.updates || p.group.is("updates")
	case p.inside:
		p.group.add(c)
	case c == '[':
		p.inside, p.last, p.group = true, false, name{}
	case p.last:
		p.tuple = true
	}
}

func (p *path) isTuple() bool { return p.tuple || p.last }

// percent undoes %XX and + of a form.
type percent struct {
	kept [3]byte
	size int
}

func (p *percent) next(c byte) []byte {
	if p.size > 0 {
		if _, ok := unhex(c); ok {
			p.kept[p.size] = c
			p.size++
			if p.size < 3 {
				return nil
			}
			high, _ := unhex(p.kept[1])
			low, _ := unhex(p.kept[2])
			p.size, p.kept[0] = 0, high<<4|low
			return p.kept[:1]
		}
		// Not a code after all: PHP leaves it as it is.
		size := p.size
		p.size = 0
		if c == '%' {
			out := append([]byte(nil), p.kept[:size]...)
			p.kept[0], p.size = '%', 1
			return out
		}
		p.kept[size] = c
		return p.kept[:size+1]
	}
	switch c {
	case '%':
		p.kept[0], p.size = '%', 1
		return nil
	case '+':
		c = ' '
	}
	p.kept[0] = c
	return p.kept[:1]
}

// formReader goes through name=value&name=value.
type formReader struct {
	percent
	valued, hit bool
	path        path
	word        word
}

func (f *formReader) read(chunk []byte) {
	for _, c := range chunk {
		switch {
		case c == '&':
			f.end()
		case c == '=' && !f.valued:
			f.valued, f.percent = true, percent{}
		default:
			for _, c := range f.next(c) {
				if f.valued {
					f.word.add(c)
				} else {
					f.path.add(c)
				}
			}
		}
	}
}

func (f *formReader) end() {
	f.hit = f.hit || f.valued && f.path.isTuple() && f.word.isSynth()
	f.valued, f.percent, f.path, f.word = false, percent{}, path{}, word{}
}

func (f *formReader) found() []string {
	if f.hit {
		return []string{Livewire}
	}
	return nil
}

const (
	outside = iota
	inHeaders
	inValue

	headersKept = 4 << 10
)

var phpUpload = regexp.MustCompile(`(?is)content-disposition:.*filename\s*=\s*(?:"[^"]*|'[^']*|[^\s;"']*)\.(?:php\d?|phtml|phar|pht)\.?\s*(?:["';]|$)`)

// partsReader goes through multipart/form-data. The boundary is not trusted, a
// request may name several: any line that starts with -- may be one. Taken for
// a boundary by mistake, such a line only adds to the headers of the part.
type partsReader struct {
	state         int
	column        int
	dash, cut, cr bool
	hit, upload   bool

	path     path
	word     word
	headers  []byte
	progress progress
}

func (p *partsReader) read(chunk []byte) {
	for _, c := range chunk {
		if c == '\n' {
			p.cr = false
			p.endLine()
			continue
		}
		if p.cr {
			p.cr = false
			p.add('\r')
		}
		if c == '\r' {
			p.cr = true
			continue
		}
		p.add(c)
	}
}

func (p *partsReader) add(c byte) {
	if p.state == inHeaders {
		// To PHP a zero is the end of the line, and at its start the end of the headers.
		if p.cut = p.cut || c == 0; p.cut {
			return
		}
	}
	p.column++
	if p.column == 2 && p.dash && c == '-' && p.state != inHeaders {
		p.end()
		p.state, p.path, p.word, p.headers = inHeaders, path{}, word{}, p.headers[:0]
		p.progress.size, p.progress.other = 0, false
	}
	p.dash = p.column == 1 && c == '-'

	switch p.state {
	case inHeaders:
		p.path.add(c)
		p.progress.add(c)
		if len(p.headers) < headersKept {
			p.headers = append(p.headers, c)
		}
	case inValue:
		p.word.add(c)
	}
}

func (p *partsReader) endLine() {
	if p.state == inHeaders {
		p.progress.endLine()
	}
	switch {
	case p.state == inHeaders && p.column == 0:
		p.state = inValue
		p.upload = p.upload || phpUpload.Match(p.headers)
	case p.state == inValue:
		p.word.add('\n')
	}
	p.column, p.dash, p.cut = 0, false, false
}

func (p *partsReader) end() {
	p.hit = p.hit || p.state == inValue && p.path.isTuple() && p.word.isSynth()
}

func (p *partsReader) found() (codes []string) {
	if p.hit {
		codes = append(codes, Livewire)
	}
	if p.upload {
		codes = append(codes, PhpUpload)
	}
	if p.progress.hit {
		codes = append(codes, Php2Shell)
	}
	return codes
}

// progressField is the name PHP looks for, in this very case, to keep the
// progress of an upload in the session.
const progressField = "PHP_SESSION_UPLOAD_PROGRESS"

// progress looks for that name as a whole word in the headers of a part.
type progress struct {
	size       int
	other, hit bool
}

func (p *progress) add(c byte) {
	switch {
	case !alphanumeric(c) && c != '_':
		p.endLine()
		p.size, p.other = 0, false
	case p.other || p.size == len(progressField) || progressField[p.size] != c:
		p.other = true
	default:
		p.size++
	}
}

// endLine does not end the word: PHP glues a line without a colon to the one before.
func (p *progress) endLine() {
	p.hit = p.hit || !p.other && p.size == len(progressField)
}

// flightReader finds "$1:constructor:constructor", a reference React follows
// into the prototype. React reads the number leniently, so any text may stand there.
type flightReader struct {
	state int
	after bool // the segment follows a colon
	hit   bool
	escapes
	segment name
}

const (
	between = iota
	atStart
	inReference
)

func (f *flightReader) read(chunk []byte) {
	for i := 0; i < len(chunk) && !f.hit; i++ {
		c := chunk[i]
		if f.state == between {
			next := bytes.IndexByte(chunk[i:], '"')
			if next < 0 {
				return
			}
			i += next
			f.state, f.escapes = atStart, escapes{}
			continue
		}
		if c == 0 {
			continue
		}
		if c == '"' && !f.pending() {
			f.check()
			f.state = atStart
			continue
		}
		c, ok := f.next(c)
		if !ok {
			continue
		}
		if f.state == atStart {
			switch c {
			case '$':
				f.state, f.after, f.segment = inReference, false, name{}
			case '"':
			default:
				f.state = between
			}
			continue
		}
		if c == ':' || c == '"' {
			f.check()
			f.after, f.segment = c == ':', name{}
			continue
		}
		f.segment.add(c)
	}
}

func (f *flightReader) check() {
	if f.state == inReference && f.after {
		f.hit = f.hit || f.segment.is("constructor") || f.segment.is("__proto__") || f.segment.is("prototype")
	}
}

func (f *flightReader) end() {}

func (f *flightReader) found() []string {
	if f.hit {
		return []string{ReactFlight}
	}
	return nil
}

// decoded hands a form on to a reader that knows nothing of %XX.
type decoded struct {
	percent
	to reader
}

func (d *decoded) read(chunk []byte) {
	out := make([]byte, 0, len(chunk)+3)
	for _, c := range chunk {
		out = append(out, d.next(c)...)
	}
	d.to.read(out)
}

func (d *decoded) end() { d.to.end() }

func (d *decoded) found() []string { return d.to.found() }
