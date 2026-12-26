package policy

import (
	"testing"
	"time"
)

const checked = `{
	"version": "v1",
	"key": "0123456789abcdef0123456789abcdef",
	"rules": {"sqli": {"ids": [1]}},
	"default": {"modes": {"sqli": "check"}},
	"sites": {
		"pages": {"modes": {"sqli": "off"}, "check": {"scope": "paths", "pages": ["/login", "/wp-login.php", "/account/*", "/shop/new*"], "skip": ["/account/hook", "/api/*"]}},
		"all": {"modes": {"sqli": "off"}, "check": {"scope": "all", "until": 1000, "ttl": 3600, "pages": ["/login"], "skip": ["/api/*"]}}
	}
}`

func TestPagesUnderCheck(t *testing.T) {
	p, err := Parse([]byte(checked))
	if err != nil {
		t.Fatal(err)
	}
	pages := p.Site("pages").Check
	for uri, want := range map[string]string{
		"/login": "/login", "/login?next=/": "/login", "/login/": "/login", "/LOGIN": "/login", "//login": "/login",
		"/%6cogin": "/login", "/x/../login": "/login", "/index.php/login": "/login", "/login%2f": "/login",
		"/wp-login.php": "/wp-login.php", "/wp-login.php/x": "/wp-login.php",
		"/account": "/account/*", "/account/": "/account/*", "/account/a/b": "/account/*", "/index.php/account/a": "/account/*",
		"/account/a%0Ab": "/account/*",
		"/shop/new-in":   "/shop/new*",
		"/":              "", "/logins": "", "/login/x": "", "/accounts": "", "/account/hook": "", "/api/login": "", "/?p=/login": "",
	} {
		if got, ok := pages.Page(CleanPath(uri), time.Now()); got != want || ok != (want != "") {
			t.Errorf("%s belongs to %q, expected %q", uri, got, want)
		}
	}
	if pages.TTL != defaultTTL {
		t.Errorf("ttl %d", pages.TTL)
	}
}

func TestWholeSiteGoesBackToThePages(t *testing.T) {
	p, err := Parse([]byte(checked))
	if err != nil {
		t.Fatal(err)
	}
	all := p.Site("all").Check
	during, after := time.Unix(999, 0), time.Unix(1000, 0)
	for uri, want := range map[string][2]string{
		"/": {"*", ""}, "/catalog": {"*", ""}, "/login": {"/login", "/login"}, "/api/x": {"", ""},
		"/robots.txt": {"", ""}, "/sitemap-1.xml": {"", ""}, "/.well-known/acme-challenge/x": {"", ""}, "/favicon.ico": {"", ""},
		"/x/robots.txt": {"*", ""}, "/.well-known/../admin": {"*", ""},
	} {
		if got, _ := all.Page(CleanPath(uri), during); got != want[0] {
			t.Errorf("%s during the attack belongs to %q", uri, got)
		}
		if got, _ := all.Page(CleanPath(uri), after); got != want[1] {
			t.Errorf("%s after the attack belongs to %q", uri, got)
		}
	}
}

func TestCheckNeedsAKey(t *testing.T) {
	for name, raw := range map[string]string{
		"no key":        `{"version":"1","rules":{"a":{"ids":[1]}},"default":{"modes":{"a":"check"}}}`,
		"no key either": `{"version":"1","rules":{"a":{"ids":[1]}},"sites":{"x":{"check":{"scope":"all"}}}}`,
		"unknown scope": `{"version":"1","key":"0123456789abcdef0123456789abcdef","rules":{"a":{"ids":[1]}},"sites":{"x":{"check":{"scope":"some"}}}}`,
	} {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	p, err := Parse([]byte(checked))
	if err != nil {
		t.Fatal(err)
	}
	if !p.Site("unknown").Asks() || !p.Site("pages").Asks() || parse(t).Site("shop").Asks() {
		t.Error("who asks")
	}
}
