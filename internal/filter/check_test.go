package filter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Deploykin/waf/internal/policy"
)

const (
	firefox = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"
	sqlLink = "/item?id=1+UNION+SELECT+1,2,3"
)

func newCheck(t *testing.T, check string) stand {
	t.Helper()
	s := newStand(t, `"site-1":{"modes":{"livewire":"block","sqli":"check"},"allow":[],"check":`+check+`}`)
	s.bots.dns = fakeDNS{}
	return s
}

const pagesOnly = `{"scope":"paths","ttl":3600,"pages":["/login","/admin/*"],"skip":["/api/*"],"search_engines":true}`

func (s stand) open(uri string, headers map[string]string) *httptest.ResponseRecorder {
	return s.visit("GET", uri, "", headers)
}

func (s stand) visit(method, uri, body string, headers map[string]string) *httptest.ResponseRecorder {
	all := map[string]string{"Accept": "text/html,*/*", "User-Agent": firefox, "X-Deploykin-Rules": "0", "X-Deploykin-Check": "1", "X-Deploykin-Scheme": "https"}
	if method != "GET" || strings.Contains(uri, "UNION") {
		all["X-Deploykin-Rules"] = "1"
	}
	for name, value := range headers {
		all[name] = value
	}
	return s.send(method, uri, body, all)
}

func seedOf(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	found := regexp.MustCompile(`data-seed="([^"]+)"`).FindStringSubmatch(w.Body.String())
	if found == nil {
		t.Fatalf("no check in the answer: %d %s", w.Code, w.Body.String())
	}
	return found[1]
}

// answer does what the page does and returns the pass.
func (s stand) answer(t *testing.T, seed string, headers map[string]string, more ...string) (*httptest.ResponseRecorder, string) {
	t.Helper()
	form := url.Values{"s": {seed}, "n": {solve(seed)}, "p": {"0"}, "w": {"0"}}
	for i := 0; i < len(more); i += 2 {
		form.Set(more[i], more[i+1])
	}
	all := map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Accept": "*/*"}
	for name, value := range headers {
		all[name] = value
	}
	w := s.visit("POST", checkPath, form.Encode(), all)
	for _, cookie := range w.Result().Cookies() {
		if cookie.Name == cookiePass {
			return w, cookiePass + "=" + cookie.Value
		}
	}
	return w, ""
}

func (s stand) letThrough(t *testing.T, uri string) string {
	t.Helper()
	w := s.open(uri, nil)
	pressed := "0"
	if strings.Contains(w.Body.String(), `data-s="ask"`) {
		pressed = "1"
	}
	_, pass := s.answer(t, seedOf(t, w), nil, "p", pressed)
	if pass == "" {
		t.Fatal("no pass")
	}
	return pass
}

func TestVisitorPassesOnce(t *testing.T) {
	s := newCheck(t, pagesOnly)

	if !passed(s.open("/", nil)) || !passed(s.open("/api/login", nil)) {
		t.Fatal("other pages must open at once")
	}
	w := s.open("/login", map[string]string{"Accept-Language": "ru-RU,ru;q=0.9", "X-Deploykin-Host": `shop.ru"><b>`})
	page := w.Body.String()
	if w.Code != http.StatusForbidden || w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(page, `<html lang="ru">`) || !strings.Contains(page, `data-s="run"`) {
		t.Fatalf("%d %v", w.Code, w.Header())
	}
	if strings.Contains(page, "{{") || strings.Contains(page, "<b>") || !strings.Contains(page, "cb00-7105") {
		t.Error("the page is not filled in")
	}
	nonce := regexp.MustCompile(`script-src 'nonce-([^']+)'`).FindStringSubmatch(w.Header().Get("Content-Security-Policy"))
	if nonce == nil || strings.Count(page, `nonce="`+nonce[1]+`"`) != 4 {
		t.Error("the page breaks its own policy")
	}

	seed := seedOf(t, s.open("/login", nil))
	answer, pass := s.answer(t, seed, nil)
	if answer.Code != http.StatusOK || pass == "" {
		t.Fatalf("%d %s", answer.Code, answer.Body.String())
	}
	if cookie := answer.Header().Get("Set-Cookie"); !strings.Contains(cookie, "HttpOnly") || !strings.Contains(cookie, "Secure") || !strings.Contains(cookie, "SameSite=None") || !strings.Contains(cookie, "Max-Age=7200") {
		t.Error(cookie)
	}
	if w := s.open(checkPath, map[string]string{"Cookie": pass}); w.Code != http.StatusOK {
		t.Errorf("the pass is not recognised: %d", w.Code)
	}
	if w := s.open(checkPath, nil); w.Code != http.StatusForbidden {
		t.Errorf("no cookie, and still %d", w.Code)
	}
	for _, uri := range []string{"/login", "/admin/users", "/admin"} {
		if !passed(s.open(uri, map[string]string{"Cookie": pass})) {
			t.Errorf("%s asks again", uri)
		}
	}
	if !passed(s.visit("POST", "/login", "{}", map[string]string{"Cookie": pass})) {
		t.Error("the form was refused")
	}
	if passed(s.open("/login", map[string]string{"Cookie": pass, "User-Agent": "curl/8"})) {
		t.Error("the pass works in another browser")
	}
	if s.log.Len() != 0 {
		t.Errorf("an ordinary visitor left %s", s.log)
	}
}

func TestCookieFitsTheScheme(t *testing.T) {
	s := newCheck(t, pagesOnly)
	plain := map[string]string{"X-Deploykin-Scheme": "http"}

	w, _ := s.answer(t, seedOf(t, s.open("/login", plain)), plain)
	cookie := w.Header().Get("Set-Cookie")
	if !strings.HasPrefix(cookie, "dk_pass_http=") || strings.Contains(cookie, "Secure") || !strings.Contains(cookie, "SameSite=Lax") {
		t.Error(cookie)
	}
	pass, _, _ := strings.Cut(cookie, ";")
	for _, scheme := range []string{"http", "https"} {
		if !passed(s.open("/login", map[string]string{"X-Deploykin-Scheme": scheme, "Cookie": pass})) {
			t.Errorf("not recognised over %s", scheme)
		}
	}
	behind := map[string]string{"X-Deploykin-Scheme": "http", "X-Forwarded-Proto": "https"}
	if w, _ := s.answer(t, seedOf(t, s.open("/login", behind)), behind); !strings.Contains(w.Header().Get("Set-Cookie"), "Secure") {
		t.Error("the visitor of a CDN is on https")
	}
}

func TestWhoGetsNoPass(t *testing.T) {
	s := newCheck(t, pagesOnly)
	seed := seedOf(t, s.open("/login", nil))

	for name, try := range map[string][]string{"unsolved": {"n", "x"}, "driven by a script": {"w", "1"}, "forged": {"s", seed + "x"}} {
		if w, pass := s.answer(t, seed, nil, try...); w.Code != http.StatusForbidden || pass != "" {
			t.Errorf("%s: %d %s", name, w.Code, pass)
		}
	}
	if w, pass := s.answer(t, seed, map[string]string{"X-Deploykin-Client": "198.51.100.1"}); w.Code != http.StatusForbidden || pass != "" {
		t.Error("solved for somebody else")
	}
	old := newSeed("0123456789abcdef0123456789abcdef", who{"shop.ru", network("203.0.113.5"), firefox}, true, time.Now().Add(-time.Hour))
	w, pass := s.answer(t, old, nil, "p", "1")
	var told struct{ Seed string }
	if err := json.Unmarshal(w.Body.Bytes(), &told); err != nil || pass != "" || !strings.HasPrefix(told.Seed, "b.") {
		t.Fatalf("an old task must be replaced: %s", w.Body)
	}
	if _, pass := s.answer(t, told.Seed, nil); pass != "" {
		t.Error("nobody pressed the button")
	}
	if _, pass := s.answer(t, told.Seed, nil, "p", "1"); pass == "" {
		t.Error("the button was pressed for nothing")
	}
}

func TestAnswerFitsWhoAsks(t *testing.T) {
	s := newCheck(t, `{"scope":"all","search_engines":true}`)
	background := map[string]string{"Accept": "*/*", "Sec-Fetch-Mode": "cors"}
	with := func(more map[string]string) map[string]string {
		for name, value := range background {
			if more[name] == "" {
				more[name] = value
			}
		}
		return more
	}

	if w := s.visit("POST", "/login", "a=1", nil); w.Code != 403 || !strings.Contains(w.Body.String(), `data-get="0"`) {
		t.Errorf("a form: %d", w.Code)
	}
	if w := s.open("/data", with(map[string]string{})); w.Code != 403 || strings.Contains(w.Body.String(), "<") || w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("a background request: %d %v %s", w.Code, w.Header(), w.Body)
	}
	if w := s.visit("POST", "/livewire/update", `{"components":[]}`, with(map[string]string{"X-Livewire": "1"})); w.Code != 419 {
		t.Errorf("Livewire: %d", w.Code)
	}
	if w := s.open("/users?page=2", with(map[string]string{"X-Livewire-Navigate": "1"})); !strings.Contains(w.Body.String(), "data-seed") {
		t.Error("wire:navigate shows what it gets, so it must get the page")
	}
	if w := s.open("/users?page=2", with(map[string]string{"X-Inertia": "true"})); w.Code != 409 || w.Header().Get("X-Inertia-Location") != "/users?page=2" {
		t.Errorf("Inertia: %d %v", w.Code, w.Header())
	}
	if w := s.visit("POST", "/users", "{}", with(map[string]string{"X-Inertia": "true", "Referer": "https://shop.ru/users/new?a=1"})); w.Header().Get("X-Inertia-Location") != "/users/new?a=1" {
		t.Errorf("Inertia form: %v", w.Header())
	}
	if w := s.visit("POST", "/users", "{}", with(map[string]string{"X-Inertia": "true", "Referer": "https://evil.ru/x"})); w.Header().Get("X-Inertia-Location") != "/" {
		t.Errorf("a strange referer: %v", w.Header())
	}
	if !passed(s.visit("OPTIONS", "/users", "", map[string]string{"Access-Control-Request-Method": "PUT"})) {
		t.Error("a preflight carries no cookies and cannot pass")
	}
	if w := s.visit("HEAD", "/", "", nil); w.Code != 403 || w.Body.Len() != 0 {
		t.Errorf("HEAD: %d %s", w.Code, w.Body)
	}
	s.visitors.waiting = map[string]*visitor{}
	if w := s.open("/", map[string]string{"Sec-Purpose": "prefetch"}); w.Code != 403 || len(s.visitors.waiting) != 0 {
		t.Error("a prefetch is not a visitor")
	}
	if !passed(s.open("/style.css", map[string]string{"X-Deploykin-Check": "0"})) {
		t.Error("nginx said there is nothing to check")
	}
}

func TestBackgroundRequestsOutliveThePass(t *testing.T) {
	s := newCheck(t, pagesOnly)
	key := s.state.Load().policy.Key
	me := who{"shop.ru", network("203.0.113.5"), firefox}
	late := cookiePass + "=" + newPass(key, me, "seed", time.Now().Add(-time.Minute))
	gone := cookiePass + "=" + newPass(key, me, "seed", time.Now().Add(-2*time.Hour))

	if passed(s.open("/login", map[string]string{"Cookie": late})) {
		t.Error("a page must ask again")
	}
	if !passed(s.visit("POST", "/login", "a=1", map[string]string{"Cookie": late})) {
		t.Error("a form filled in for a while was lost")
	}
	if passed(s.visit("POST", "/login", "a=1", map[string]string{"Cookie": gone})) {
		t.Error("the pass never ends")
	}
}

func TestLivewireFormOfACheckedPage(t *testing.T) {
	s := newCheck(t, pagesOnly)
	body := func(page string) string {
		snapshot, _ := json.Marshal(map[string]any{"data": map[string]any{}, "memo": map[string]any{"path": page}})
		raw, _ := json.Marshal(map[string]any{"_token": "x", "components": []any{map[string]any{"snapshot": string(snapshot), "updates": map[string]any{}}}})
		return string(raw)
	}
	send := func(uri, body string, headers map[string]string) int {
		all := map[string]string{"Accept": "*/*", "X-Deploykin-Check": "0", "X-Livewire": "1"}
		for name, value := range headers {
			all[name] = value
		}
		w := s.visit("POST", uri, body, all)
		if passed(w) {
			return 200
		}
		return w.Code
	}

	for name, c := range map[string]struct {
		uri, body string
		want      int
	}{
		"checked page":       {"/livewire/update", body("login"), 419},
		"checked section":    {"/livewire-5f/update", body("admin/users"), 419},
		"own address":        {"/lw", body("login"), 419},
		"another page":       {"/livewire/update", body("about"), 200},
		"home page":          {"/livewire/update", body("/"), 200},
		"escaped":            {"/livewire/update", strings.ReplaceAll(body("login"), "memo", `\u006demo`), 419},
		"no page in it":      {"/livewire/update", `{"components":[]}`, 419},
		"sent as a form":     {"/livewire/update", "components[0][snapshot]=x", 419},
		"padded and cut off": {"/livewire/update", `{"x":"` + strings.Repeat("a", 1<<20) + `",` + body("login")[1:], 419},
	} {
		if got := send(c.uri, c.body, nil); got != c.want {
			t.Errorf("%s: %d, expected %d", name, got, c.want)
		}
	}
	if got := send("/livewire/update", body("login"), map[string]string{"X-Livewire": ""}); got != 403 {
		t.Errorf("without the header: %d", got)
	}
	if got := send("/livewire/update", body("login"), map[string]string{"Cookie": s.letThrough(t, "/login")}); got != 200 {
		t.Errorf("with a pass: %d", got)
	}
	if !passed(s.visit("POST", "/import", `{"snapshot":"x"}`, nil)) || !passed(s.visit("POST", "/import", `[1,"snapshot"]`, nil)) {
		t.Error("somebody else's JSON was refused")
	}
}

func TestRuleLetsBrowsersThrough(t *testing.T) {
	s := newCheck(t, pagesOnly)

	if w := s.open(sqlLink, nil); w.Code != 403 || !strings.Contains(w.Body.String(), `data-s="ask"`) {
		t.Fatalf("a doubtful link must show the button: %d", w.Code)
	}
	if w := s.open("/login", nil); !strings.Contains(w.Body.String(), `data-s="ask"`) {
		t.Error("the address is in the events and still passes without the button")
	}
	pass := s.letThrough(t, sqlLink)
	if !passed(s.open(sqlLink, map[string]string{"Cookie": pass})) {
		t.Error("a person was refused")
	}
	refused, line, _ := strings.Cut(s.log.String(), "\n")
	if !strings.Contains(refused, " action=check ") || strings.Count(line, "\n") != 1 || !strings.Contains(line, " action=pass ban=0 ") || !strings.Contains(line, " rule=sqli ") || !strings.Contains(line, " status=pass ") {
		t.Errorf("unexpected log: %s", line)
	}

	s.log.Reset()
	if !passed(s.open("/api"+sqlLink, nil)) || !strings.Contains(s.log.String(), " action=watch ") {
		t.Errorf("where nobody can pass the check the rule only logs: %s", s.log)
	}
	if w := s.visit("POST", "/livewire/update", attack, map[string]string{"Cookie": pass}); w.Code != 403 {
		t.Errorf("a pass is not a way around the rules that block: %d", w.Code)
	}
}

func TestBackgroundRequestOwesTheCheck(t *testing.T) {
	s := newCheck(t, `{"scope":"off","search_engines":true}`)

	w := s.open(sqlLink, map[string]string{"Accept": "application/json"})
	if w.Code != 403 || !strings.Contains(w.Header().Get("Set-Cookie"), cookieOwed+"=1") {
		t.Fatalf("%d %v", w.Code, w.Header())
	}
	if !passed(s.open("/catalog", nil)) {
		t.Error("nothing is owed here")
	}
	owes := map[string]string{"Cookie": cookieOwed + "=1"}
	if !passed(s.open("/catalog.json", map[string]string{"Cookie": cookieOwed + "=1", "Accept": "*/*"})) {
		t.Error("only a page can show the check")
	}
	page := s.open("/catalog", owes)
	answer, pass := s.answer(t, seedOf(t, page), owes, "p", "1")
	if pass == "" || !strings.Contains(strings.Join(answer.Header().Values("Set-Cookie"), "\n"), cookieOwed+"=;") {
		t.Fatalf("the debt was not paid: %v", answer.Header())
	}
	if !passed(s.open("/catalog", map[string]string{"Cookie": cookieOwed + "=1; " + pass})) {
		t.Error("the page asks again")
	}
}

type fakeDNS struct{}

func (fakeDNS) LookupAddr(_ context.Context, ip string) ([]string, error) {
	switch ip {
	case "66.249.66.1", "203.0.113.66":
		return []string{"crawl-66-249-66-1.googlebot.com."}, nil
	case "203.0.113.99":
		return nil, &net.DNSError{IsTimeout: true}
	}
	return nil, &net.DNSError{IsNotFound: true}
}

func (fakeDNS) LookupHost(_ context.Context, name string) ([]string, error) {
	if name == knownName {
		return []string{"66.249.66.1"}, nil
	}
	return nil, &net.DNSError{IsNotFound: true}
}

type brokenDNS struct{}

func (brokenDNS) LookupAddr(context.Context, string) ([]string, error) { return nil, errors.New("x") }
func (brokenDNS) LookupHost(context.Context, string) ([]string, error) { return nil, errors.New("x") }

func TestRobots(t *testing.T) {
	const google, telegram = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "TelegramBot (like TwitterBot)"
	s := newCheck(t, `{"scope":"all","search_engines":true,"link_previews":true}`)
	as := func(s stand, agent, ip, uri string) bool {
		return passed(s.open(uri, map[string]string{"User-Agent": agent, "X-Deploykin-Client": ip}))
	}

	if !as(s, google, "66.249.66.1", "/") {
		t.Error("the search engine was refused")
	}
	for name, ip := range map[string]string{"no name": "203.0.113.5", "a name that is not its own": "203.0.113.66", "a name nobody answers about": "203.0.113.99"} {
		if as(s, google, ip, "/") {
			t.Errorf("a false search engine got through: %s", name)
		}
	}
	if !as(s, google, "10.0.0.4", "/") || !as(s, telegram, "203.0.113.5", "/") {
		t.Error("behind a balancer and for link previews the name is enough")
	}
	if as(s, telegram, "203.0.113.5", sqlLink) || passed(s.visit("POST", "/", "a=1", map[string]string{"User-Agent": telegram})) {
		t.Error("the name alone is not enough for that")
	}
	if !as(s, google, "66.249.66.1", sqlLink) || !strings.Contains(s.log.String(), "action=watch") {
		t.Error("the search engine follows every link it finds")
	}

	strict := newCheck(t, `{"scope":"all"}`)
	if as(strict, google, "66.249.66.1", "/") || as(strict, telegram, "203.0.113.5", "/") {
		t.Error("the site has asked to check them too")
	}
	blind := newCheck(t, `{"scope":"all","search_engines":true}`)
	blind.bots.dns = brokenDNS{}
	if !as(blind, google, "203.0.113.5", "/") {
		t.Error("without DNS the search engines must not be lost")
	}
	busy := newCheck(t, `{"scope":"all","search_engines":true}`)
	for range lookupsAtOnce {
		busy.bots.slots <- struct{}{}
	}
	if w := busy.open("/", map[string]string{"User-Agent": google}); w.Code != 503 || w.Header().Get("Retry-After") == "" {
		t.Errorf("%d", w.Code)
	}
}

func TestMonitoringOfThePanel(t *testing.T) {
	s := newCheck(t, `{"scope":"all"}`)
	key := s.state.Load().policy.Key
	probe := func(until time.Time) string { return stamp(until) + "." + sign(key, "probe", "site-1", stamp(until)) }

	if !passed(s.open("/", map[string]string{probeHeader: probe(time.Now().Add(time.Minute))})) {
		t.Error("the panel would think the site is down")
	}
	if passed(s.open("/", map[string]string{probeHeader: probe(time.Now().Add(-time.Minute))})) || passed(s.open("/", map[string]string{probeHeader: "x.y"})) {
		t.Error("a probe that is not one")
	}
}

func TestCounting(t *testing.T) {
	s := newCheck(t, pagesOnly)
	start := time.Now()
	from := func(ip string) map[string]string { return map[string]string{"X-Deploykin-Client": ip} }
	shared := s.state.Load().policy.IsShared

	s.letThrough(t, "/login")
	w := s.open("/login", from("192.0.2.1"))
	for range 3 {
		s.visit("POST", "/login", "a=1", from("192.0.2.1"))
	}
	s.visitors.sweep(start.Add(time.Minute), shared)
	if s.log.Len() != 0 {
		t.Fatalf("too early: %s", s.log)
	}
	s.visitors.sweep(start.Add(3*time.Minute), shared)
	if log := s.log.String(); !regexp.MustCompile(`(?m)^192\.0\.2\.1 \[[^\]]+\] action=check ban=0 site=site-1 host=shop\.ru rule=browser hit=0 status=403 times=3 "POST /login"$`).MatchString(log) ||
		!strings.Contains(log, ` status=403 "GET /login"`) || strings.Count(log, "\n") != 2 {
		t.Fatalf("unexpected log: %s", log)
	}
	if !s.visitors.isDoubtful("192.0.2.1", start.Add(4*time.Minute)) {
		t.Error("who has failed once must press the button")
	}

	s.log.Reset()
	s.visitors.sweep(start.Add(6*time.Minute), shared)
	if log := s.log.String(); !strings.HasPrefix(log, "@tally [") || !strings.HasSuffix(log, `] site=site-1 auto=1 button=0 failed=1 "/login"`+"\n") {
		t.Fatalf("unexpected tally: %s", log)
	}

	s.log.Reset()
	if _, pass := s.answer(t, seedOf(t, w), from("192.0.2.1")); pass == "" {
		t.Fatal("better late than never")
	}
	s.visitors.close()
	if log := s.log.String(); !strings.HasSuffix(log, `auto=1 button=0 failed=-1 "/login"`+"\n") {
		t.Fatalf("the failure was not taken back: %s", log)
	}
}

func TestCountingIsBounded(t *testing.T) {
	log := &strings.Builder{}
	v := newVisitors(NewLog(log))
	now := time.Now()
	for i := range waitingAtMost + 5 {
		v.asked(string(rune(i+1000)), page{"site-1", "*"}, event{client: "192.0.2.1", outcome: unchecked, code: browser}, false, now)
	}
	if len(v.waiting) != waitingAtMost || v.tallies[page{"site-1", "*"}].failed != 5 {
		t.Errorf("%d wait", len(v.waiting))
	}
	v.sweep(now.Add(3*time.Minute), func(string) bool { return false })
	if lines := strings.Count(log.String(), "\n"); lines != linesPerSweep || v.log.Dropped() != waitingAtMost-linesPerSweep {
		t.Errorf("%d lines", lines)
	}
	v.sweep(now.Add(2*time.Hour), func(string) bool { return false })
	if len(v.waiting)+len(v.doubtful) != 0 {
		t.Error("nothing is forgotten")
	}
}

func livewireBody(pages ...string) string {
	components := []string{}
	for _, page := range pages {
		snapshot, _ := json.Marshal(map[string]any{"data": map[string]any{}, "memo": map[string]any{"path": page}})
		quoted, _ := json.Marshal(string(snapshot))
		components = append(components, `{"snapshot":`+string(quoted)+`,"updates":{}}`)
	}
	return `{"_token":"x","components":[` + strings.Join(components, ",") + `]}`
}

func TestLivewireFormCannotHideItsPage(t *testing.T) {
	const query = "/livewire/update?components%5B0%5D%5Bsnapshot%5D=%7B%22memo%22%3A%7B%22path%22%3A%22login%22%7D%7D"
	about, login := livewireBody("about"), livewireBody("login")
	first, second := strings.Index(about, `{"snapshot"`), strings.LastIndex(about, "]}")
	component := about[first:second]
	loginOf := login[strings.Index(login, `{"snapshot"`):strings.LastIndex(login, "]}")]

	for name, sent := range map[string]struct{ uri, kind, body string }{
		"the name in another case":   {"/livewire/update", "application/json", strings.Replace(login, `"updates"`, `"Snapshot":`+component[len(`{"snapshot":`):strings.Index(component, `,"updates"`)]+`,"updates"`, 1)},
		"after an innocent one":      {"/livewire/update", "application/json", livewireBody("about", "login")},
		"padded after the first one": {"/livewire/update", "application/json", `{"components":[` + component + `,{"x":"` + strings.Repeat("a", 1<<20) + `"},` + loginOf + `]}`},
		"named twice":                {"/livewire/update", "application/json", about[:len(about)-1] + `,"x":"` + strings.Repeat("a", 1<<20) + `",` + login[1:]},
		"an object for a list":       {"/my/updates", "application/json", `{"components":{"0":` + loginOf + `}}`},
		"in the query":               {query, "application/x-www-form-urlencoded", about},
		"in the query, empty JSON":   {query, "application/json", `{}`},
		"in the query of a route":    {strings.Replace(query, "/livewire/update", "/my/updates", 1), "application/json", `{}`},
		"as a form":                  {"/my/updates", "application/x-www-form-urlencoded", "components%5B0%5D%5Bsnapshot%5D=x"},
		"Livewire 2":                 {"/livewire/message/login", "application/json", `{"fingerprint":{"id":"a","path":"login","method":"GET"},"updates":[]}`},
	} {
		s := newCheck(t, pagesOnly)
		if passed(s.visit("POST", sent.uri, sent.body, map[string]string{"Accept": "*/*", "X-Deploykin-Check": "0", "Content-Type": sent.kind})) {
			t.Errorf("%s: the form went through", name)
		}
	}

	s := newCheck(t, pagesOnly)
	for name, sent := range map[string]struct{ uri, body string }{
		"another page":            {"/livewire/update", about},
		"another page, version 2": {"/livewire/message/cart", `{"fingerprint":{"id":"a","path":"about"},"updates":[]}`},
		"ordinary JSON":           {"/orders", `{"note":"a snapshot of the components"}`},
	} {
		if !passed(s.visit("POST", sent.uri, sent.body, map[string]string{"Accept": "*/*", "X-Deploykin-Check": "0"})) {
			t.Errorf("%s was stopped", name)
		}
	}
	if !passed(s.visit("POST", "/orders", "note=a+snapshot+of+the+components", map[string]string{"X-Deploykin-Check": "0", "Content-Type": "application/x-www-form-urlencoded"})) {
		t.Error("an ordinary form was stopped")
	}
}

func TestLivewireFormOfAPageWithoutLatinLetters(t *testing.T) {
	s := newCheck(t, `{"scope":"paths","ttl":3600,"pages":["/вход"]}`)
	headers := map[string]string{"Accept": "*/*", "X-Deploykin-Check": "0", "X-Livewire": "1"}
	if passed(s.visit("POST", "/livewire/update", livewireBody("%D0%B2%D1%85%D0%BE%D0%B4"), headers)) {
		t.Error("the form is not checked")
	}
}

func TestFloodDoesNotOpenALivewireForm(t *testing.T) {
	s := newCheck(t, pagesOnly)
	for range parallel {
		s.slots <- struct{}{}
	}
	if passed(s.visit("POST", "/livewire/update", livewireBody("login"), map[string]string{"Accept": "*/*", "X-Deploykin-Check": "0", "X-Livewire": "1"})) {
		t.Error("the form went through while the filter was busy")
	}
}

func TestManifestIsNotAVisitor(t *testing.T) {
	s := newCheck(t, `{"scope":"all","ttl":3600}`)
	if !passed(s.open("/manifest.json", map[string]string{"Accept": "*/*"})) {
		t.Error("browsers ask for the manifest without cookies")
	}
	s.open("/pwa/manifest.json", map[string]string{"Accept": "*/*", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "manifest"})
	if len(s.visitors.waiting) != 0 {
		t.Error("the visitor will be counted as one who has not passed")
	}
}

func TestPageCalledOnlyInTheBackgroundCanBePassed(t *testing.T) {
	for name, headers := range map[string]map[string]string{
		"fetch":   {"Accept": "application/json", "Sec-Fetch-Mode": "cors"},
		"inertia": {"Accept": "text/html", "Sec-Fetch-Mode": "cors", "X-Inertia": "true"},
		"htmx":    {"Accept": "*/*", "Sec-Fetch-Mode": "cors", "HX-Request": "true"},
	} {
		s := newCheck(t, pagesOnly)
		w := s.visit("POST", "/login", `{"a":1}`, headers)
		if len(w.Result().Cookies()) != 1 {
			t.Fatalf("%s: %v", name, w.Header())
		}
		owed := w.Result().Cookies()[0]
		if passed(s.open("/", map[string]string{"Cookie": owed.Name + "=" + owed.Value})) {
			t.Errorf("%s: the open page does not show the check", name)
		}
	}
}

func TestSiteCallsItself(t *testing.T) {
	s := newCheck(t, `{"scope":"all","ttl":3600}`)
	from := func(client, server string, more ...string) bool {
		headers := map[string]string{"Accept": "*/*", "X-Deploykin-Client": client, "X-Deploykin-Server": server}
		for i := 0; i < len(more); i += 2 {
			headers[more[i]] = more[i+1]
		}
		return passed(s.visit("POST", "/wp-cron.php", "", headers))
	}
	if !from("203.0.113.9", "203.0.113.9") || !from("127.0.0.1", "127.0.0.1") || !from("192.0.2.80", "10.0.0.8") {
		t.Error("the cron of the site was stopped")
	}
	if from("203.0.113.9", "203.0.113.8") || from("", "") {
		t.Error("somebody else is taken for the site")
	}
	if from("127.0.0.1", "127.0.0.1", "X-Forwarded-For", "203.0.113.5") || from("127.0.0.1", "127.0.0.1", "Cf-Connecting-Ip", "203.0.113.5") {
		t.Error("visitors of a tunnel are taken for the site")
	}
}

func TestInertiaStaysOnTheSite(t *testing.T) {
	s := newCheck(t, `{"scope":"all","ttl":3600}`)
	for _, from := range []string{"https://shop.ru//evil.example/x", `https://shop.ru/\\evil.example/x`} {
		w := s.visit("POST", "/users", "{}", map[string]string{"X-Inertia": "true", "Sec-Fetch-Mode": "cors", "Referer": from})
		if to := w.Header().Get("X-Inertia-Location"); strings.HasPrefix(to, "//") || strings.HasPrefix(to, `/\`) {
			t.Errorf("%s leads to %s", from, to)
		}
	}
	w := s.open("//evil.example/x", map[string]string{"X-Inertia": "true", "Sec-Fetch-Mode": "cors"})
	if to := w.Header().Get("X-Inertia-Location"); to != "/evil.example/x" {
		t.Error(to)
	}
}

func TestMemoryDoesNotGrowWithTheRequests(t *testing.T) {
	s := newCheck(t, `{"scope":"all","ttl":3600}`)
	used := func() uint64 {
		var stats runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&stats)
		return stats.HeapAlloc >> 20
	}
	before, pad := used(), strings.Repeat("a", 7000)
	for i := range 2000 {
		for j := range pathsEach {
			s.open(fmt.Sprintf("/%d-%s", j, pad), map[string]string{"X-Deploykin-Client": fmt.Sprintf("2001:db8::%x", i), "Accept": "*/*"})
		}
		s.open("/", map[string]string{"X-Deploykin-Client": "10.0.0.4", "User-Agent": fmt.Sprintf("%d%s", i, pad), "Accept": "*/*"})
	}
	if grown := used() - before; len(s.visitors.waiting) != 4000 || grown > 12 {
		t.Errorf("%d visitors took %d MiB", len(s.visitors.waiting), grown)
	}
}

func TestPassingLeavesWhatWasRefused(t *testing.T) {
	s := newCheck(t, `{"scope":"off","ttl":3600}`)
	once := newCheck(t, `{"scope":"off","ttl":3600}`)
	for range 4 {
		s.open(sqlLink, map[string]string{"Accept": "*/*"})
	}
	s.answer(t, seedOf(t, s.open(sqlLink, nil)), nil, "p", "1")
	if got := s.log.String(); !strings.Contains(got, "action=check") || !strings.Contains(got, "rule=sqli") || !strings.Contains(got, "times=4") {
		t.Errorf("the log: %q", got)
	}
	once.answer(t, seedOf(t, once.open(sqlLink, nil)), nil, "p", "1")
	if got := once.log.String(); got != "" {
		t.Errorf("a visitor who passed at once is in the log: %q", got)
	}
}

func TestOneAnswerCountsOnce(t *testing.T) {
	s := newCheck(t, `{"scope":"all","ttl":3600}`)
	seed := seedOf(t, s.open("/", nil))
	for range 10 {
		s.answer(t, seed, nil)
	}
	if got := *s.visitors.tallies[page{"site-1", policy.WholeSite}]; got.auto != 1 || len(s.visitors.tallies) != 1 {
		t.Errorf("%+v", got)
	}
}
