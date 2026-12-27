package policy

import (
	"strings"
	"testing"
)

func limited(limit string) string {
	return `{"version":"v1","key":"0123456789abcdef0123456789abcdef","rules":{"sqli":{"ids":[1]}},"default":{"modes":{"sqli":"off"}},"sites":{"x":{"modes":{"sqli":"off"},"limit":` + limit + `}}}`
}

func TestWhatIsCounted(t *testing.T) {
	for limit, expected := range map[string]map[string]bool{
		`{"mode":"block","rate":10,"per":1,"burst":50,"scope":"all","skip":["/api/*","/health"]}`: {
			"/": true, "/login": true, "/login?x=1": true, "/api/x": false, "/x/../api/x": false, "/api": true, "/health": false, "/health/x": true,
			"/robots.txt": false, "/.well-known/acme-challenge/x": false,
		},
		`{"mode":"watch","rate":10,"per":60,"burst":0,"scope":"paths","pages":["/login","/search*"],"skip":["/search/hints"]}`: {
			"/": false, "/login": true, "/login/": true, "/index.php/login": true, "/search": true, "/searching": true, "/search/hints": false,
		},
		`{"mode":"off","rate":0,"per":7,"scope":"all"}`: {"/": false},
		`{}`: {"/": false},
	} {
		p, err := Parse([]byte(limited(limit)))
		if err != nil {
			t.Fatalf("%s: %v", limit, err)
		}
		site := p.Site("x")
		for uri, want := range expected {
			if got := site.Limit.Covers(CleanPath(uri)); got != want {
				t.Errorf("%s: %s is counted: %v", limit, uri, got)
			}
		}
	}
}

func TestLimitOnlyAsksWhenItStops(t *testing.T) {
	const terms = `"rate":10,"per":1,"burst":50,"scope":"all","allow":["198.51.100.40","2001:db8::/32"]`
	for limit, asks := range map[string]bool{
		`{"mode":"block","check":true,` + terms + `}`:  true,
		`{"mode":"block","check":false,` + terms + `}`: false,
		`{"mode":"watch","check":true,` + terms + `}`:  false,
		`{"mode":"off","check":true,` + terms + `}`:    false,
	} {
		p, err := Parse([]byte(limited(limit)))
		if err != nil {
			t.Fatal(err)
		}
		if site := p.Site("x"); site.Asks() != asks {
			t.Errorf("%s asks: %v", limit, site.Asks())
		}
	}
	p, _ := Parse([]byte(limited(`{"mode":"block",` + terms + `}`)))
	site := p.Site("x")
	if !site.Limit.Allows("198.51.100.40") || !site.Limit.Allows("2001:db8::7") || site.Limit.Allows("198.51.100.41") || site.Limit.Allows("") {
		t.Error("who is not counted")
	}
	if site = p.Site("another"); site.Limit.Active() {
		t.Error("the limit of one site works on another")
	}
}

func TestBrokenLimitIsRefused(t *testing.T) {
	for _, limit := range []string{
		`{"mode":"check","rate":10,"per":1,"scope":"all"}`,
		`{"mode":"block","rate":10,"per":1,"scope":"off"}`,
		`{"mode":"block","rate":10,"per":1}`,
		`{"mode":"block","rate":0,"per":1,"scope":"all"}`,
		`{"mode":"block","rate":10001,"per":1,"scope":"all"}`,
		`{"mode":"block","rate":10,"per":0,"scope":"all"}`,
		`{"mode":"block","rate":10,"per":2,"scope":"all"}`,
		`{"mode":"block","rate":10,"per":1,"burst":-1,"scope":"all"}`,
		`{"mode":"block","rate":10,"per":1,"scope":"all","allow":["office"]}`,
	} {
		if _, err := Parse([]byte(limited(limit))); err == nil {
			t.Errorf("%s was accepted", limit)
		}
	}
	noKey := strings.Replace(limited(`{"mode":"watch","rate":10,"per":1,"scope":"all"}`), `"key":"0123456789abcdef0123456789abcdef",`, "", 1)
	if _, err := Parse([]byte(noKey)); err == nil {
		t.Error("without a key anybody could sign a probe")
	}
}
