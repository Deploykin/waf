package filter

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

const strict = `"rate":1,"per":60,"burst":4,"scope":"all"`

func newLimit(t *testing.T, limit string) stand {
	t.Helper()
	s := newStand(t, `"site-1":{"modes":{"livewire":"block","sqli":"check"},"allow":[],"check":{"scope":"off","ttl":3600},"limit":`+limit+`}`)
	s.bots.dns = fakeDNS{}
	return s
}

// use takes everything the address may ask for.
func (s stand) use(t *testing.T, headers map[string]string) {
	t.Helper()
	for i := range 5 {
		if w := s.open(fmt.Sprintf("/page/%d", i), headers); !passed(w) {
			t.Fatalf("request %d: %d %s", i, w.Code, w.Body.String())
		}
	}
}

func isRefusal(w *httptest.ResponseRecorder) bool {
	seconds, err := strconv.Atoi(w.Header().Get("Retry-After"))
	return w.Code == http.StatusTooManyRequests && err == nil && seconds >= 5 && w.Header().Get("X-Accel-Redirect") == "" && w.Header().Get("Cache-Control") == "no-store"
}

func TestRefusalPage(t *testing.T) {
	s := newLimit(t, `{"mode":"block",`+strict+`}`)
	s.use(t, nil)

	w := s.open("/catalog", map[string]string{"Accept-Language": "ru", "X-Deploykin-Host": `shop.ru"><b>`})
	page := w.Body.String()
	if !isRefusal(w) || !strings.Contains(page, `<html lang="ru">`) || !strings.Contains(page, "<title>Слишком много запросов</title>") || !strings.Contains(page, `data-get="1"`) {
		t.Fatalf("%d %v", w.Code, w.Header())
	}
	if left := regexp.MustCompile(`\{\{\w+\}\}`).FindString(page); left != "" {
		t.Errorf("%s is not filled in", left)
	}
	if strings.Contains(page, `ru"><b>`) || !strings.Contains(page, "shop.ru&#34;&gt;") {
		t.Error("what the visitor has sent is not escaped")
	}
	if !strings.Contains(page, code("203.0.113.5")) || !strings.Contains(page, `data-left="`+w.Header().Get("Retry-After")+`"`) {
		t.Error("no code or no time")
	}
	nonce := regexp.MustCompile(`script-src 'nonce-([^']+)'`).FindStringSubmatch(w.Header().Get("Content-Security-Policy"))
	if nonce == nil || strings.Count(page, `nonce="`+nonce[1]+`"`) != 2 || strings.Contains(page, "style=\"") {
		t.Error("the page breaks its own policy")
	}

	form := s.visit("POST", "/order", "a=1", map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Sec-Fetch-Mode": "navigate"})
	if !isRefusal(form) || !strings.Contains(form.Body.String(), `data-get="0"`) {
		t.Errorf("a form: %d %s", form.Code, form.Body.String())
	}
	background := s.open("/api/items", map[string]string{"Accept": "application/json", "Sec-Fetch-Mode": "cors"})
	if !isRefusal(background) || strings.Contains(background.Body.String(), "<html") {
		t.Errorf("a background request: %d %s", background.Code, background.Body.String())
	}
	if head := s.visit("HEAD", "/", "", nil); !isRefusal(head) || head.Body.Len() != 0 {
		t.Errorf("HEAD: %d, %d bytes", head.Code, head.Body.Len())
	}
	if s.limited.Load() != 4 {
		t.Errorf("%d are counted as refused", s.limited.Load())
	}
}

func TestPersonPassesTheCheckAndGoesOn(t *testing.T) {
	s := newLimit(t, `{"mode":"block","check":true,`+strict+`}`)
	s.use(t, nil)

	w := s.open("/catalog", nil)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `data-s="run"`) {
		t.Fatalf("no check: %d", w.Code)
	}
	if refusal := s.open("/api/items", map[string]string{"Accept": "application/json"}); !isRefusal(refusal) {
		t.Errorf("the check cannot be shown there, and still %d", refusal.Code)
	}
	if ahead := s.open("/next", map[string]string{"Sec-Purpose": "prefetch"}); !isRefusal(ahead) {
		t.Errorf("nobody is there to pass the check, and still %d", ahead.Code)
	}
	_, pass := s.answer(t, seedOf(t, w), nil)
	if pass == "" {
		t.Fatal("no pass")
	}
	s.use(t, map[string]string{"Cookie": pass})
	if again := s.open("/catalog", map[string]string{"Cookie": pass}); !isRefusal(again) {
		t.Errorf("a pass is not a way around the limit: %d", again.Code)
	}
	if neighbour := s.open("/catalog", nil); neighbour.Code != http.StatusForbidden || !strings.Contains(neighbour.Body.String(), `data-s="ask"`) {
		t.Errorf("a neighbour must see the check: %d", neighbour.Code)
	}
	if forged := s.open("/catalog", map[string]string{"Cookie": cookiePass + "=a.b.c.d"}); forged.Code != http.StatusForbidden {
		t.Errorf("a forged pass: %d", forged.Code)
	}

	s.limits.finish(noon)
	log := s.log.String()
	if !strings.Contains(log, `"solved":1`) || strings.Contains(log, "rule=browser") {
		t.Errorf("the same is told twice, or not at all: %s", log)
	}
}

func TestLimitOnlyWatches(t *testing.T) {
	s := newLimit(t, `{"mode":"watch","check":true,"ban":true,`+strict+`}`)
	for range 20 {
		if w := s.open("/catalog", nil); !passed(w) {
			t.Fatalf("%d", w.Code)
		}
	}
	if w := s.open(sqlLink, nil); passed(w) {
		t.Error("the rules work as before")
	}
	s.limits.finish(noon)
	if !strings.Contains(s.log.String(), `"mode":"watch"`) || s.limited.Load() != 0 {
		t.Error(s.log)
	}
}

func TestWhoIsNotCounted(t *testing.T) {
	s := newLimit(t, `{"mode":"block","skip":["/hooks/*"],"allow":["198.51.100.40"],`+strict+`}`)
	key, until := s.state.Load().policy.Key, strconv.FormatInt(time.Now().Add(time.Minute).Unix(), 36)
	for name, headers := range map[string]map[string]string{
		"an office on the list": {"X-Deploykin-Client": "198.51.100.40"},
		"trusted on the server": {"X-Deploykin-Client": "198.51.100.7"},
		"a balancer":            {"X-Deploykin-Client": "10.0.0.8"},
		"the server itself":     {"X-Deploykin-Client": "192.0.2.80"},
		"the monitoring":        {probeHeader: until + "." + sign(key, "probe", "site-1", until)},
		"a search engine":       {"X-Deploykin-Client": "66.249.66.1", "User-Agent": "Mozilla/5.0 (compatible; Googlebot/2.1)"},
		"a picture":             {"X-Deploykin-Check": "0"},
	} {
		for i := range 8 {
			if w := s.open("/catalog", headers); !passed(w) {
				t.Errorf("%s, request %d: %d", name, i, w.Code)
				break
			}
		}
	}
	for range 8 {
		if !passed(s.open("/hooks/payment", nil)) || !passed(s.open("/robots.txt", nil)) {
			t.Error("a path on the list")
		}
	}
	s.use(t, map[string]string{"User-Agent": "Mozilla/5.0 (compatible; Googlebot/2.1)"})
	if passed(s.open("/catalog", map[string]string{"User-Agent": "Mozilla/5.0 (compatible; Googlebot/2.1)"})) {
		t.Error("anybody can call itself a search engine")
	}
	s.use(t, map[string]string{"X-Deploykin-Client": "192.0.2.80", "X-Forwarded-For": "192.0.2.1"})
	if passed(s.open("/catalog", map[string]string{"X-Deploykin-Client": "192.0.2.80", "X-Forwarded-For": "192.0.2.1"})) {
		t.Error("a proxy on the server brings visitors")
	}
}

func TestLimitOfChosenPages(t *testing.T) {
	s := newLimit(t, `{"mode":"block","rate":1,"per":60,"burst":4,"scope":"paths","pages":["/login"]}`)
	for range 8 {
		if !passed(s.open("/catalog", nil)) || !passed(s.visit("POST", "/livewire/update", livewireBody("catalog"), map[string]string{"X-Livewire": "1", "X-Deploykin-Check": "0"})) {
			t.Fatal("the rest of the site is not counted")
		}
	}
	form := func() *httptest.ResponseRecorder {
		return s.visit("POST", "/livewire/update", livewireBody("login"), map[string]string{"X-Livewire": "1", "Accept": "*/*", "X-Deploykin-Check": "0"})
	}
	for i := range 5 {
		if w := form(); !passed(w) {
			t.Fatalf("attempt %d: %d", i, w.Code)
		}
	}
	if w := form(); !isRefusal(w) {
		t.Errorf("passwords can be guessed through the common address of Livewire: %d", w.Code)
	}
	if w := s.open("/login", nil); !isRefusal(w) {
		t.Errorf("the page and its form are counted together: %d", w.Code)
	}
	unclear := s.visit("POST", "/livewire/update", `{"components":[{"snapshot":"{"}]}`, map[string]string{"X-Livewire": "1", "Accept": "*/*", "X-Deploykin-Check": "0"})
	if passed(unclear) {
		t.Error("a request that does not say where it is from may be from the login page")
	}
}

func TestRefusedAreNotKeptWhole(t *testing.T) {
	s := newLimit(t, `{"mode":"block",`+strict+`}`)
	s.use(t, nil)
	for range 5 {
		if w := s.open(sqlLink, nil); !isRefusal(w) {
			t.Fatalf("%d", w.Code)
		}
	}
	if s.checked.Load() != 0 {
		t.Error("the rules have looked at a request that is refused anyway")
	}
}

func TestLiveSocket(t *testing.T) {
	s := newLimit(t, `{"mode":"block",`+strict+`}`)
	s.use(t, nil)
	s.open("/catalog", nil)
	ask := func(url string, into any) {
		w := httptest.NewRecorder()
		s.Status().ServeHTTP(w, httptest.NewRequest("GET", url, nil))
		if err := json.Unmarshal(w.Body.Bytes(), into); err != nil {
			t.Fatal(err)
		}
	}
	var live, empty Live
	ask("http://status/limit?site=site-1", &live)
	ask("http://status/limit?site=site-9", &empty)
	if live.Refused != 1 || len(live.Rows) != 1 || live.Rows[0].IP != "203.0.113.5" || live.Rows[0].Refusals != 1 || live.Rows[0].Path != "/catalog" || empty.Rows == nil || len(empty.Rows) != 0 {
		t.Errorf("%+v %+v", live, empty)
	}
	var status Status
	ask("http://status/", &status)
	if status.Limited != 1 || status.PolicyVersion != "v1" {
		t.Errorf("%+v", status)
	}
}
