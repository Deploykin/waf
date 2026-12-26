package policy

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

type Scope string

const (
	Nobody  Scope = "off"
	Pages   Scope = "paths"
	Website Scope = "all"
)

// WholeSite is what a page is called when every page of the site is checked.
const WholeSite = "*"

// Check says who has to prove being a browser on a site, and who does not.
type Check struct {
	Scope Scope `json:"scope"`
	// Until is when the check of the whole site goes back to the chosen pages. Zero is never.
	Until int64 `json:"until"`
	// Button makes every visitor press it, not only the doubtful ones.
	Button bool `json:"button"`
	// TTL is for how many seconds a visitor is remembered.
	TTL           int64    `json:"ttl"`
	Pages         []string `json:"pages"`
	Skip          []string `json:"skip"`
	SearchEngines bool     `json:"search_engines"`
	LinkPreviews  bool     `json:"link_previews"`

	pages []*regexp.Regexp
	skip  []*regexp.Regexp
}

// Files that robots and browsers ask for on their own. Certificates are issued through /.well-known.
var open = regexp.MustCompile(`(?i)^/(?:robots\.txt|favicon\.ico|(?:app-)?ads\.txt|manifest\.json|sitemap[^/]*\.xml(?:\.gz)?|\.well-known/.*)$`)

const defaultTTL = 86400

func (c *Check) prepare() error {
	switch c.Scope {
	case "":
		c.Scope = Nobody
	case Nobody, Pages, Website:
	default:
		return fmt.Errorf("policy: unknown scope %q of the browser check", c.Scope)
	}
	if c.TTL <= 0 {
		c.TTL = defaultTTL
	}
	c.pages, c.skip = nil, nil
	for _, page := range c.Pages {
		c.pages = append(c.pages, regexp.MustCompile(pagePattern(page)))
	}
	for _, path := range c.Skip {
		c.skip = append(c.skip, regexp.MustCompile(skipPattern(path)))
	}
	return nil
}

// Page names the chosen page the path belongs to, as it was written in the panel.
func (c *Check) Page(cleanPath string, now time.Time) (string, bool) {
	if c.Scope == Nobody || c.Scope == "" || c.Skips(cleanPath) {
		return "", false
	}
	for i, page := range c.pages {
		if page.MatchString(cleanPath) {
			return c.Pages[i], true
		}
	}
	if c.Scope == Website && (c.Until == 0 || now.Unix() < c.Until) {
		return WholeSite, true
	}
	return "", false
}

// Skips reports a path nobody is checked on: its clients are not browsers.
func (c *Check) Skips(cleanPath string) bool {
	if open.MatchString(cleanPath) {
		return true
	}
	for _, path := range c.skip {
		if path.MatchString(cleanPath) {
			return true
		}
	}
	return false
}

// pagePattern takes in the other addresses of the same page: /login/, /index.php/login
// and /wp-login.php/anything. The panel writes the same patterns for nginx.
func pagePattern(page string) string {
	head := `(?is)^(?:/index\.php)?`
	if prefix, ok := strings.CutSuffix(page, "/*"); ok {
		return head + regexp.QuoteMeta(prefix) + `(?:/.*)?$`
	}
	if prefix, ok := strings.CutSuffix(page, "*"); ok {
		return head + regexp.QuoteMeta(prefix) + `.*$`
	}
	page = strings.TrimRight(page, "/")
	if strings.HasSuffix(strings.ToLower(page), ".php") {
		return head + regexp.QuoteMeta(page) + `(?:/.*)?$`
	}
	return head + regexp.QuoteMeta(page) + `/*$`
}

func skipPattern(path string) string {
	if prefix, ok := strings.CutSuffix(path, "*"); ok {
		return `(?s)^` + regexp.QuoteMeta(prefix) + `.*$`
	}
	return `^` + regexp.QuoteMeta(path) + `$`
}
