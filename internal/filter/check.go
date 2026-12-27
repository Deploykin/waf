package filter

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/Deploykin/waf/internal/engine"
	"github.com/Deploykin/waf/internal/policy"
)

// Where the page of the check sends its answer. nginx always brings it here.
const checkPath = "/.deploykin-check"

//go:embed page.html
var pageHTML string

// request is what nginx says about a visitor, next to the request itself.
type request struct {
	*http.Request
	client, host, site, path string
	secure                   bool
	// The site calls itself: the cron of WordPress, a page rendered on the server.
	own bool
	// What nginx wants to know: whether the rules agree, and whether the sender is a browser.
	rules, check bool
	// Only in the detailed mode.
	draft *draft
}

func read(r *http.Request) request {
	q := request{
		Request: r,
		client:  r.Header.Get("X-Deploykin-Client"),
		host:    r.Header.Get("X-Deploykin-Host"),
		site:    r.Header.Get("X-Deploykin-Site"),
		// A CDN may talk to the server over http while the visitor is on https.
		secure: r.Header.Get("X-Deploykin-Scheme") == "https" || r.Header.Get("X-Forwarded-Proto") == "https",
		rules:  r.Header.Get("X-Deploykin-Rules") != "0",
		check:  r.Header.Get("X-Deploykin-Check") != "0",
		path:   policy.CleanPath(r.RequestURI),
	}
	q.own = q.client != "" && q.client == r.Header.Get("X-Deploykin-Server")
	for name := range r.Header {
		if strings.HasPrefix(name, "X-Deploykin-") && name != probeHeader {
			r.Header.Del(name)
		}
	}
	return q
}

// The panel sees whether a site is alive by opening it, and signs that request.
const probeHeader = "X-Deploykin-Probe"

// A proxy or a tunnel on the same server brings visitors from its own address, and says so.
func (q request) isOwn(p *policy.Policy) bool {
	for _, name := range []string{"X-Forwarded-For", "Forwarded", "X-Real-Ip", "Cf-Connecting-Ip"} {
		if q.Header.Get(name) != "" {
			return false
		}
	}
	return q.own || p.IsOwn(q.client)
}

func (q request) who(p *policy.Policy) who {
	host, _, _ := strings.Cut(strings.ToLower(q.host), ":")
	v := who{host: strings.TrimSuffix(host, "."), agent: q.UserAgent()}
	if !p.IsShared(q.client) {
		v.network = network(q.client)
	}
	return v
}

// id is one visitor for the counters. Behind a balancer the address says nothing.
func (q request) id(p *policy.Policy) string {
	if p.IsShared(q.client) {
		agent := sha256.Sum256([]byte(q.UserAgent()))
		return q.site + " " + q.client + " " + string(agent[:16])
	}
	return q.site + " " + q.client
}

// A page opened over http may not touch a cookie set over https, so there the
// cookies go by another name.
const overHTTP = "_http"

func (q request) cookie(name string) string {
	for _, name := range []string{name, name + overHTTP} {
		if cookie, err := q.Cookie(name); err == nil && cookie.Value != "" {
			return cookie.Value
		}
	}
	return ""
}

// opensPage reports a request whose answer the visitor will see as a page.
func (q request) opensPage() bool {
	if mode := q.Header.Get("Sec-Fetch-Mode"); mode != "" && mode != "navigate" {
		return q.Header.Get("X-Livewire-Navigate") != ""
	}
	return q.Header.Get("X-Livewire-Navigate") != "" || strings.Contains(q.Header.Get("Accept"), "text/html")
}

// looksAhead is a page the browser asks for before anybody has opened it.
func (q request) looksAhead() bool {
	return strings.Contains(q.Header.Get("Sec-Purpose")+q.Header.Get("Purpose"), "prefetch")
}

func (q request) isRead() bool { return q.Method == http.MethodGet || q.Method == http.MethodHead }

// standing is why a request needs no check, if it needs none.
type standing int

const (
	stranger standing = iota
	hasPass
	// Cannot pass the check, but is let through all the same.
	exempt
	// Only names itself, so this is not enough where a rule has doubts.
	named
	tooBusy
)

func (f *Filter) standing(q request, now *state, site policy.Site, at time.Time) standing {
	if q.Method == http.MethodOptions && q.Header.Get("Access-Control-Request-Method") != "" {
		return exempt
	}
	grace := time.Duration(0)
	if !q.isRead() || !q.opensPage() {
		grace = min(time.Duration(site.Check.TTL)*time.Second, graceAtMost)
	}
	if f.passes.valid(now.policy.Key, q.who(now.policy), q.cookie(cookiePass), grace, at) {
		return hasPass
	}
	if q.isOwn(now.policy) || validProbe(now.policy.Key, q.site, q.Header.Get(probeHeader), at) || site.Check.Skips(q.path) {
		return exempt
	}
	if site.Check.SearchEngines {
		if now.policy.IsShared(q.client) && claimed(q.UserAgent()) != nil {
			// The address of a balancer says nothing about who is behind it.
			return named
		}
		switch f.bots.identify(q.UserAgent(), q.client) {
		case genuine:
			return exempt
		case unclear:
			return tooBusy
		}
	}
	if site.Check.LinkPreviews && isLinkPreview(q.Request) {
		return named
	}
	return stranger
}

// decide lets a request through, or answers it with the check. doubts are the
// rules that let only browsers through.
func (f *Filter) decide(w http.ResponseWriter, q request, now *state, site policy.Site, doubts []engine.Match, pages []string) {
	at := time.Now()
	checked, needed := "", false
	for _, path := range pages {
		if name, ok := site.Check.Page(path, at); ok && !needed {
			checked, needed = name, true
		}
	}
	owes := q.cookie(cookieOwed) != "" && q.isRead() && q.opensPage() && site.Asks()
	if !needed && !owes && len(doubts) == 0 {
		pass(w)
		return
	}

	switch who := f.standing(q, now, site, at); {
	case who == tooBusy:
		w.Header().Set("Retry-After", "120")
		http.Error(w, "Try again later", http.StatusServiceUnavailable)
		return
	case who == hasPass:
		f.report(q, doubts, letIn)
	case who == exempt, who == named && len(doubts) == 0:
		f.report(q, doubts, watched)
	default:
		f.ask(w, q, now, site, doubts, checked, at)
		return
	}
	pass(w)
}

func (f *Filter) report(q request, matches []engine.Match, what outcome) {
	for _, match := range matches {
		e := q.event(match.Code, what)
		e.id = match.ID
		f.log.write(e)
		q.draft.note(what, match)
	}
}

func (q request) event(code string, what outcome) event {
	return event{client: q.client, site: q.site, host: q.host, method: q.Method, path: q.path, code: code, outcome: what}
}

// ask answers with the check instead of the site.
func (f *Filter) ask(w http.ResponseWriter, q request, now *state, site policy.Site, doubts []engine.Match, checked string, at time.Time) {
	f.asked.Add(1)
	f.instead(w, q)
	header := w.Header()
	button := site.Check.Button || len(doubts) > 0 || f.visitors.isDoubtful(q.client, at)

	// The browser only looks ahead, there may be nobody to pass the check.
	if q.looksAhead() {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	e := q.event(browser, unchecked)
	if len(doubts) > 0 {
		e.code, e.id = doubts[0].Code, doubts[0].ID
	}
	q.draft.note(unchecked, doubts...)
	// Browsers ask for it without cookies, so it says nothing about the visitor.
	if len(doubts) > 0 || q.Header.Get("Sec-Fetch-Dest") != "manifest" {
		f.visitors.asked(q.id(now.policy), page{q.site, checked}, e, button, at)
	}

	if q.opensPage() {
		f.page(w, q, now, button, at)
		return
	}
	// The page it was sent from may be open to everybody, and then nothing would show the check.
	http.SetCookie(w, q.newCookie(cookieOwed, "1", 600))
	if q.Header.Get("HX-Request") != "" {
		header.Set("HX-Refresh", "true")
	}
	switch {
	case q.Header.Get("X-Inertia") != "":
		header.Set("X-Inertia-Location", q.sentFrom())
		w.WriteHeader(http.StatusConflict)
	case q.Header.Get("X-Livewire") != "":
		// Livewire offers to reload the page on this one, and the reload shows the check.
		http.Error(w, "Page expired", 419)
	default:
		http.Error(w, "This request needs a browser check. Open the site in a browser first.", http.StatusForbidden)
	}
}

// instead prepares an answer that is not from the site.
func (f *Filter) instead(w http.ResponseWriter, q request) {
	// nginx takes an answer to a half-read body for a failure and goes on to the site.
	_, _ = io.Copy(io.Discard, q.Body)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex")
}

// sentFrom is the page a background request was made from.
func (q request) sentFrom() string {
	if q.isRead() {
		return onSite(q.RequestURI)
	}
	if from, err := url.Parse(q.Referer()); err == nil && from.Host == q.host {
		return onSite(from.RequestURI())
	}
	return "/"
}

// onSite keeps //example.com from being taken for another site.
func onSite(uri string) string { return "/" + strings.TrimLeft(uri, `/\`) }

func (f *Filter) page(w http.ResponseWriter, q request, now *state, button bool, at time.Time) {
	state := "run"
	if button {
		state = "ask"
	}
	q.show(w, http.StatusForbidden, pageHTML, "Checking your browser", "Проверяем браузер",
		"{{state}}", state,
		"{{seed}}", newSeed(now.policy.Key, q.who(now.policy), button, at),
	)
}

// show fills in a page of ours. The values are not escaped here, except for what the visitor has sent.
func (q request) show(w http.ResponseWriter, status int, page, english, russian string, values ...string) {
	nonce := random(16)
	lang, title := "en", english
	if speaksRussian(q.Header.Get("Accept-Language")) {
		lang, title = "ru", russian
	}
	reload := "0"
	if q.isRead() {
		reload = "1"
	}

	header := w.Header()
	header.Set("Content-Type", "text/html; charset=utf-8")
	header.Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; style-src 'nonce-"+nonce+"'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Referrer-Policy", "same-origin")
	w.WriteHeader(status)
	if q.Method == http.MethodHead {
		return
	}
	_, _ = strings.NewReplacer(append(values,
		"{{nonce}}", nonce,
		"{{lang}}", lang,
		"{{title}}", title,
		"{{get}}", reload,
		"{{host}}", html.EscapeString(cut(q.host, 255)),
		"{{code}}", html.EscapeString(code(q.client)),
	)...).WriteString(w, page)
}

func speaksRussian(accepted string) bool {
	first, _, _ := strings.Cut(strings.ToLower(accepted), ",")
	return strings.HasPrefix(strings.TrimSpace(first), "ru")
}

// code lets the owner of the site find the visitor in the panel: it is the address, written shorter.
func code(client string) string {
	addr, err := netip.ParseAddr(client)
	if err != nil || !addr.Unmap().Is4() {
		return client
	}
	raw := hex.EncodeToString(addr.Unmap().AsSlice())
	return raw[:4] + "-" + raw[4:]
}

func (q request) newCookie(name, value string, seconds int) *http.Cookie {
	if !q.secure {
		name += overHTTP
	}
	cookie := &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: seconds, HttpOnly: true, SameSite: http.SameSiteLaxMode}
	if q.secure {
		// A bank sends the buyer back with a form from its own site, and Lax would lose the pass there.
		cookie.Secure, cookie.SameSite = true, http.SameSiteNoneMode
	}
	return cookie
}

// receive takes the answer of the page and hands out the pass. A GET tells the
// page whether the browser has kept it.
func (f *Filter) receive(w http.ResponseWriter, q request, now *state, site policy.Site) {
	at := time.Now()
	header := w.Header()
	header.Set("Cache-Control", "no-store")
	header.Set("Content-Type", "application/json")
	me := q.who(now.policy)

	if q.Method != http.MethodPost {
		if !f.passes.valid(now.policy.Key, me, q.cookie(cookiePass), 0, at) {
			w.WriteHeader(http.StatusForbidden)
		}
		return
	}

	q.Body = http.MaxBytesReader(w, q.Body, 1024)
	seed := q.PostFormValue("s")
	result, button := checkSeed(now.policy.Key, me, seed, q.PostFormValue("n"), at)
	if result == stale {
		_ = json.NewEncoder(w).Encode(map[string]string{"seed": newSeed(now.policy.Key, me, button, at)})
		return
	}
	driven := q.PostFormValue("w") == "1" || strings.Contains(q.UserAgent(), "Headless")
	if result == refused || driven || (button && q.PostFormValue("p") != "1") {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("{}\n"))
		return
	}

	ttl := site.Check.TTL
	pass := newPass(now.policy.Key, me, seed, at.Add(time.Duration(ttl)*time.Second))
	// Kept longer than it is valid, so that a form open since then is still recognised.
	http.SetCookie(w, q.newCookie(cookiePass, pass, int(ttl+min(ttl, int64(graceAtMost/time.Second)))))
	if q.cookie(cookieOwed) != "" {
		http.SetCookie(w, q.newCookie(cookieOwed, "", -1))
	}
	f.visitors.passed(q.id(now.policy), q.site, button)
	f.limits.solved(q.site, q.client, at)
	_, _ = w.Write([]byte("{\"ok\":true}\n"))
}
