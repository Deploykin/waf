package policy

import "testing"

const sample = `{
	"version": "v1",
	"rules": {"livewire": {"ids": [1, 2], "ban": true}, "sqli": {"ids": [3], "ban": false}},
	"trusted": ["198.51.100.7"],
	"never_ban": ["10.0.0.0/8", "2400:cb00::/32"],
	"default": {"modes": {"livewire": "block", "sqli": "watch"}, "allow": []},
	"sites": {
		"shop": {"modes": {"livewire": "off", "sqli": "block"}, "allow": [
			{"rule": "sqli", "path": "/reports/*"}, {"rule": "", "path": "/hook"}
		]},
		"off": {"modes": {"livewire": "off", "sqli": "off"}, "allow": []}
	}
}`

func parse(t *testing.T) *Policy {
	t.Helper()
	p, err := Parse([]byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSiteChoiceReplacesTheServerOne(t *testing.T) {
	p := parse(t)
	for _, c := range []struct {
		site, code string
		want       Mode
	}{
		{"shop", "livewire", Off}, {"shop", "sqli", Block},
		{"unknown", "livewire", Block}, {"unknown", "sqli", Watch}, {"unknown", "no-such-rule", Off},
	} {
		if got := p.Site(c.site).Mode(c.code, "/"); got != c.want {
			t.Errorf("%s on %s is %s, expected %s", c.code, c.site, got, c.want)
		}
	}
	if !p.Site("off").Idle() || p.Site("shop").Idle() {
		t.Error("only the site with everything off is idle")
	}
}

func TestExceptionsMatchTheResolvedPath(t *testing.T) {
	site := parse(t).Site("shop")
	for uri, want := range map[string]Mode{
		"/reports/sales?q=1":              Off,
		"/%72eports/sales":                Off,
		"/reports":                        Block,
		"/reports/../admin":               Block,
		"/reports/%2e%2e/admin":           Block,
		"/x/..//reports/a":                Off,
		"/hook":                           Off,
		"/hook/more":                      Block,
		"/admin?back=/reports/":           Block,
		"/admin#/../reports/a":            Block,
		"/admin%3F/../reports/..%2Fadmin": Block,
	} {
		if got := site.Mode("sqli", CleanPath(uri)); got != want {
			t.Errorf("%s: %s, expected %s", uri, got, want)
		}
	}
}

func TestAddresses(t *testing.T) {
	p := parse(t)
	if !p.IsTrusted("198.51.100.7") || !p.IsTrusted("::ffff:198.51.100.7") || p.IsTrusted("198.51.100.8") || p.IsTrusted("nonsense") {
		t.Error("trusted addresses")
	}
	if p.Bans("livewire", "10.1.2.3") || p.Bans("livewire", "2400:cb00::1") || p.Bans("sqli", "203.0.113.5") || !p.Bans("livewire", "203.0.113.5") {
		t.Error("bans")
	}
}

func TestBrokenPolicyIsRefused(t *testing.T) {
	for name, raw := range map[string]string{
		"not json":     `{`,
		"empty":        `{}`,
		"unknown mode": `{"version":"1","rules":{"a":{"ids":[1]}},"default":{"modes":{"a":"maybe"}}}`,
		"bad address":  `{"version":"1","rules":{"a":{"ids":[1]}},"trusted":["1.2.3"]}`,
	} {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
