// Package policy holds what was chosen in the panel: which rule does what on
// which site, whom to leave alone and whom never to ban.
package policy

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path"
	"strings"
)

type Mode string

const (
	Off   Mode = "off"
	Watch Mode = "watch"
	// Ask lets the request through once its sender has shown to be a browser.
	Ask   Mode = "check"
	Block Mode = "block"
)

type Rule struct {
	IDs []int `json:"ids"`
	Ban bool  `json:"ban"`
}

type Exception struct {
	Rule string `json:"rule"`
	Path string `json:"path"`
}

type Site struct {
	Modes map[string]Mode `json:"modes"`
	Allow []Exception     `json:"allow"`
	Check Check           `json:"check"`
	Limit Limit           `json:"limit"`
}

type Policy struct {
	Version string `json:"version"`
	// Key signs the passes of the browser check. Copies of a site behind a balancer
	// share it, so a visitor passes the check once for all of them.
	Key      string          `json:"key"`
	Rules    map[string]Rule `json:"rules"`
	Trusted  []string        `json:"trusted"`
	NeverBan []string        `json:"never_ban"`
	// Own are the public addresses of the server: behind NAT it calls its sites from there.
	Own []string `json:"own"`
	// Details asks to keep the requests that broke a rule, not only a line about each.
	Details bool            `json:"details"`
	Default Site            `json:"default"`
	Sites   map[string]Site `json:"sites"`

	codes    map[int]string
	trusted  []netip.Prefix
	neverBan []netip.Prefix
	own      []netip.Prefix
}

func Load(file string) (*Policy, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	return Parse(raw)
}

func Parse(raw []byte) (*Policy, error) {
	p := &Policy{codes: map[int]string{}}
	if err := json.Unmarshal(raw, p); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	if p.Version == "" || len(p.Rules) == 0 {
		return nil, fmt.Errorf("policy: no version or no rules")
	}
	for code, rule := range p.Rules {
		for _, id := range rule.IDs {
			p.codes[id] = code
		}
	}
	if err := p.prepare(&p.Default); err != nil {
		return nil, err
	}
	for id, site := range p.Sites {
		if err := p.prepare(&site); err != nil {
			return nil, err
		}
		p.Sites[id] = site
	}
	var err error
	if p.trusted, err = prefixes(p.Trusted); err != nil {
		return nil, err
	}
	if p.neverBan, err = prefixes(p.NeverBan); err != nil {
		return nil, err
	}
	if p.own, err = prefixes(p.Own); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *Policy) prepare(site *Site) error {
	for code, mode := range site.Modes {
		if mode != Off && mode != Watch && mode != Ask && mode != Block {
			return fmt.Errorf("policy: rule %s has unknown mode %q", code, mode)
		}
	}
	if err := site.Check.prepare(); err != nil {
		return err
	}
	if err := site.Limit.prepare(); err != nil {
		return err
	}
	// Passes and probes are signed with it, and anybody could sign with an empty one.
	if (site.Asks() || site.Limit.Active()) && len(p.Key) < 32 {
		return fmt.Errorf("policy: the browser check and the limit need a key")
	}
	return nil
}

// Site falls back to the server-wide choice: a site created a minute ago is
// covered before the panel has said anything about it.
func (p *Policy) Site(id string) Site {
	if site, ok := p.Sites[id]; ok {
		return site
	}
	return p.Default
}

func (p *Policy) Code(id int) (string, bool) {
	code, ok := p.codes[id]
	return code, ok
}

func (p *Policy) IsTrusted(ip string) bool { return contains(p.trusted, ip) }

func (p *Policy) IsOwn(ip string) bool { return contains(p.own, ip) }

// IsShared reports an address many visitors come from: a balancer or a CDN edge.
func (p *Policy) IsShared(ip string) bool { return contains(p.neverBan, ip) }

// Bans tells whether a blocked request may cost its sender a ban.
func (p *Policy) Bans(code, ip string) bool {
	return p.Rules[code].Ban && !p.IsShared(ip)
}

// Asks reports that some visitors of the site have to pass the browser check.
func (s Site) Asks() bool {
	if (s.Check.Scope != Nobody && s.Check.Scope != "") || s.Limit.Asks() {
		return true
	}
	for _, mode := range s.Modes {
		if mode == Ask {
			return true
		}
	}
	return false
}

// Idle reports that every rule is off here, so there is nothing to look for.
func (s Site) Idle() bool {
	for _, mode := range s.Modes {
		if mode != Off {
			return false
		}
	}
	return true
}

// Mode is what the rule does to a request for the given path.
func (s Site) Mode(code, cleanPath string) Mode {
	mode := s.Modes[code]
	if mode == "" || mode == Off {
		return Off
	}
	for _, e := range s.Allow {
		if (e.Rule == "" || e.Rule == code) && matches(e.Path, cleanPath) {
			return Off
		}
	}
	return mode
}

// CleanPath resolves the path the way nginx does before it picks a location.
// Exceptions are compared with this one only: /allowed/../livewire/update must
// not pass for something under /allowed.
func CleanPath(requestURI string) string {
	raw := requestURI
	if end := strings.IndexAny(raw, "?#"); end >= 0 {
		raw = raw[:end]
	}
	decoded, err := url.PathUnescape(raw)
	if err != nil {
		decoded = raw
	}
	clean := path.Clean("/" + decoded)
	if clean != "/" && strings.HasSuffix(decoded, "/") {
		clean += "/"
	}
	return clean
}

func matches(pattern, cleanPath string) bool {
	if prefix, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(cleanPath, prefix)
	}
	return pattern == cleanPath
}

func prefixes(list []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(list))
	for _, item := range list {
		if !strings.Contains(item, "/") {
			addr, err := netip.ParseAddr(item)
			if err != nil {
				return nil, fmt.Errorf("policy: %w", err)
			}
			out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
			continue
		}
		prefix, err := netip.ParsePrefix(item)
		if err != nil {
			return nil, fmt.Errorf("policy: %w", err)
		}
		out = append(out, prefix.Masked())
	}
	return out, nil
}

func contains(list []netip.Prefix, ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, prefix := range list {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}
