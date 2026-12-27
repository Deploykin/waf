package policy

import (
	"fmt"
	"net/netip"
	"regexp"
)

const limitAtMost = 10000

// Limit says how often one address may ask for the pages of a site, and what
// becomes of those who ask more often.
type Limit struct {
	// Watch only writes down who would have been stopped.
	Mode Mode `json:"mode"`
	// Rate requests in Per seconds, and Burst more at once.
	Rate  int64    `json:"rate"`
	Per   int64    `json:"per"`
	Burst int64    `json:"burst"`
	Scope Scope    `json:"scope"`
	Pages []string `json:"pages"`
	Skip  []string `json:"skip"`
	// Allow are the addresses that are not counted on this site.
	Allow []string `json:"allow"`
	// Check shows the browser check before refusing, Ban asks for a ban after many refusals.
	Check bool `json:"check"`
	Ban   bool `json:"ban"`

	pages, skip []*regexp.Regexp
	allow       []netip.Prefix
}

func (l *Limit) prepare() (err error) {
	switch l.Mode {
	case "", Off:
		*l = Limit{Mode: Off}
		return nil
	case Watch, Block:
	default:
		return fmt.Errorf("policy: unknown mode %q of the limit", l.Mode)
	}
	if l.Scope != Pages && l.Scope != Website {
		return fmt.Errorf("policy: unknown scope %q of the limit", l.Scope)
	}
	if l.Rate < 1 || l.Rate > limitAtMost || l.Burst < 0 || l.Burst > limitAtMost || (l.Per != 1 && l.Per != 60 && l.Per != 3600) {
		return fmt.Errorf("policy: a limit of %d in %d seconds and %d more makes no sense", l.Rate, l.Per, l.Burst)
	}
	l.pages, l.skip = nil, nil
	for _, page := range l.Pages {
		l.pages = append(l.pages, regexp.MustCompile(pagePattern(page)))
	}
	for _, path := range l.Skip {
		l.skip = append(l.skip, regexp.MustCompile(skipPattern(path)))
	}
	l.allow, err = prefixes(l.Allow)
	return err
}

func (l *Limit) Active() bool { return l.Mode == Watch || l.Mode == Block }

// Asks reports that somebody may have to pass the browser check because of the limit.
func (l *Limit) Asks() bool { return l.Mode == Block && l.Check }

// Covers reports a path that is counted.
func (l *Limit) Covers(cleanPath string) bool {
	if !l.Active() || open.MatchString(cleanPath) || anyMatches(l.skip, cleanPath) {
		return false
	}
	return l.Scope == Website || anyMatches(l.pages, cleanPath)
}

func (l *Limit) Allows(ip string) bool { return contains(l.allow, ip) }

func anyMatches(patterns []*regexp.Regexp, value string) bool {
	for _, pattern := range patterns {
		if pattern.MatchString(value) {
			return true
		}
	}
	return false
}
