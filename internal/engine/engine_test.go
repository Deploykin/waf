package engine

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
)

const limit = 1 << 20

type request struct {
	Name    string            `json:"name"`
	Method  string            `json:"method"`
	URI     string            `json:"uri"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
	Body64  string            `json:"body64"`
	Rule    string            `json:"rule"`
}

func read[T any](t *testing.T, name string) (value T) {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &value); err != nil {
		t.Fatal(err)
	}
	return value
}

func newEngine(t *testing.T) (*Engine, func(int) (string, bool)) {
	t.Helper()
	e, err := Load("testdata/rules.conf")
	if err != nil {
		t.Fatal(err)
	}
	names := map[int]string{}
	for code, rule := range read[map[string]struct{ IDs []int }](t, "codes.json") {
		for _, id := range rule.IDs {
			names[id] = code
		}
	}
	return e, func(id int) (string, bool) { code, ok := names[id]; return code, ok }
}

// build sends the request over the wire format, the way nginx would.
func build(t *testing.T, q request) *http.Request {
	t.Helper()
	body := q.Body
	if q.Body64 != "" {
		raw, err := base64.StdEncoding.DecodeString(q.Body64)
		if err != nil {
			t.Fatal(err)
		}
		body = string(raw)
	}
	if q.Method == "" {
		q.Method, q.URI = "POST", "/livewire/update"
	}
	var wire strings.Builder
	fmt.Fprintf(&wire, "%s %s HTTP/1.1\r\nHost: deploykin-waf\r\nContent-Length: %d\r\n", q.Method, q.URI, len(body))
	for name, value := range q.Headers {
		if !strings.EqualFold(name, "content-length") && !strings.EqualFold(name, "host") {
			fmt.Fprintf(&wire, "%s: %s\r\n", name, value)
		}
	}
	wire.WriteString("\r\n" + body)
	r, err := http.ReadRequest(bufio.NewReader(strings.NewReader(wire.String())))
	if err != nil {
		t.Fatalf("%s: %v", q.Name, err)
	}
	return r
}

func inspect(t *testing.T, e *Engine, r *http.Request, limit int64, name func(int) (string, bool)) string {
	t.Helper()
	matches, complete := e.Inspect(r, "203.0.113.5", "site.example.ru", limit, name, func([]byte) {}, func() {})
	if !complete {
		t.Error("the rules ran out of time")
	}
	return codes(matches)
}

func codes(matches []Match) string {
	list := make([]string, len(matches))
	for i, match := range matches {
		list[i] = match.Code
	}
	return strings.Join(list, ",")
}

func TestOrdinaryRequestsBreakNoRule(t *testing.T) {
	e, name := newEngine(t)
	for _, q := range read[[]request](t, "clean.json") {
		if got := inspect(t, e, build(t, q), limit, name); got != "" {
			t.Errorf("%s: %s %s broke %s", q.Name, q.Method, q.URI, got)
		}
	}
}

func TestAttacksBreakTheirRule(t *testing.T) {
	e, name := newEngine(t)
	for _, q := range read[[]request](t, "attacks.json") {
		if got := inspect(t, e, build(t, q), limit, name); got != q.Rule {
			t.Errorf("%s: %s %s broke %q, expected %q", q.Name, q.Method, q.URI, got, q.Rule)
		}
	}
}

func TestDisguisedExploitsAreRecognised(t *testing.T) {
	e, name := newEngine(t)
	for _, q := range read[[]request](t, "disguises.json") {
		if got := inspect(t, e, build(t, q), limit, name); got != q.Rule {
			t.Errorf("%s broke %q, expected %q", q.Name, got, q.Rule)
		}
	}
}

func TestPaddingDoesNotHideAnExploit(t *testing.T) {
	e, name := newEngine(t)
	pad := strings.Repeat("x", 3<<20)
	attack := `"components":[{"updates":{"a":[["x"],{"s":"clctn","class":"X"}]}}]`
	part := "--B\r\nContent-Disposition: form-data; name=\"%s\"\r\n\r\n%s\r\n"

	for title, q := range map[string]request{
		"json":         {Headers: map[string]string{"Content-Type": "application/json"}, Body: `{"pad":"` + pad + `",` + attack + `}`},
		"escaped json": {Headers: map[string]string{"Content-Type": "application/json"}, Body: `{"pad":"` + pad + `",` + strings.Replace(attack, `"clctn"`, `"\u0063lctn"`, 1) + `}`},
		"form":         {Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, Body: "p=" + pad + "&components%5B0%5D%5Bupdates%5D%5Ba%5D%5B1%5D%5B%73%5D=%63lctn"},
		"multipart":    {Headers: map[string]string{"Content-Type": "multipart/form-data; boundary=B"}, Body: fmt.Sprintf(part, "p", pad) + fmt.Sprintf(part, "components[0][updates][a][1][s]", "clctn") + "--B--\r\n"},
	} {
		if got := inspect(t, e, build(t, q), limit, name); got != "livewire" {
			t.Errorf("%s broke %q", title, got)
		}
	}

	for title, q := range map[string]request{
		"photo in json":      {Headers: map[string]string{"Content-Type": "application/json"}, Body: `{"photo":"` + pad + `","s":"int","updates":1}`},
		"livewire save":      {Headers: map[string]string{"Content-Type": "application/json"}, Body: `{"components":[{"snapshot":"{\"data\":{\"tags\":[[\"a\"],{\"s\":\"arr\"}]}}","updates":{"content":"` + pad + `"}}]}`},
		"file with the text": {Headers: map[string]string{"Content-Type": "multipart/form-data; boundary=B"}, Body: "--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.json\"\r\n\r\n" + pad + `{"updates":[1,{"s":"clctn"}]}` + "\r\n--B--\r\n"},
	} {
		if got := inspect(t, e, build(t, q), limit, name); got != "" {
			t.Errorf("%s broke %q", title, got)
		}
	}
}

func BenchmarkOrdinaryForm(b *testing.B) {
	e, err := Load("testdata/rules.conf")
	if err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		r, _ := http.NewRequest("POST", "/contact", strings.NewReader("name=Ivan&message=Hello+there"))
		r.RequestURI = "/contact"
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		e.Inspect(r, "203.0.113.5", "a.ru", limit, func(int) (string, bool) { return "", false }, func([]byte) {}, func() {})
	}
}
