package filter

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	// nginx waits two seconds for the whole answer.
	lookupPatience = 1200 * time.Millisecond
	lookupsAtOnce  = 32
	botsAtMost     = 20000

	genuineLasts = 24 * time.Hour
	fakeLasts    = time.Hour
	healthLasts  = time.Minute

	// A name that always resolves, to tell a broken resolver from an address without a name.
	knownName = "crawl-66-249-66-1.googlebot.com"
)

// Search engines publish the domains their robots resolve to and back.
var searchEngines = []struct {
	names, domains []string
}{
	{[]string{"googlebot", "google-inspectiontool", "adsbot-google", "mediapartners-google", "storebot-google", "googleother"}, []string{".googlebot.com", ".google.com"}},
	{[]string{"yandex.com/bots"}, []string{".yandex.ru", ".yandex.net", ".yandex.com"}},
	{[]string{"bingbot", "bingpreview", "adidxbot"}, []string{".search.msn.com"}},
	{[]string{"applebot"}, []string{".applebot.apple.com"}},
	{[]string{"mail.ru_bot"}, []string{".mail.ru"}},
	{[]string{"baiduspider"}, []string{".baidu.com", ".baidu.jp"}},
	{[]string{"seznambot"}, []string{".seznam.cz"}},
}

// These have neither a domain nor a stable list of addresses, so the name is all there is.
var linkPreviews = []string{
	"telegrambot", "whatsapp", "vkshare", "facebookexternalhit", "facebot", "twitterbot", "slackbot",
	"slack-imgproxy", "discordbot", "linkedinbot", "skypeuripreview", "viber", "odklbot", "pinterest",
}

func isLinkPreview(r *http.Request) bool {
	return (r.Method == http.MethodGet || r.Method == http.MethodHead) && containsAny(strings.ToLower(r.UserAgent()), linkPreviews)
}

type identity int

const (
	notABot identity = iota
	genuine
	fake
	// Too many to tell apart right now.
	unclear
)

type resolver interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
}

type bots struct {
	dns resolver

	mu        sync.Mutex
	known     map[string]remembered
	healthy   bool
	healthyAt time.Time
	slots     chan struct{}
}

type remembered struct {
	identity identity
	until    time.Time
}

func newBots() *bots {
	return &bots{dns: net.DefaultResolver, known: map[string]remembered{}, slots: make(chan struct{}, lookupsAtOnce)}
}

func (b *bots) identify(userAgent, ip string) identity {
	domains := claimed(userAgent)
	if domains == nil {
		return notABot
	}
	id := ip + " " + domains[0]
	now := time.Now()

	b.mu.Lock()
	seen, ok := b.known[id]
	b.mu.Unlock()
	if ok && now.Before(seen.until) {
		return seen.identity
	}

	select {
	case b.slots <- struct{}{}:
		defer func() { <-b.slots }()
	default:
		return unclear
	}
	ctx, cancel := context.WithTimeout(context.Background(), lookupPatience)
	defer cancel()

	who, lasts := fake, fakeLasts
	belongs, broken := b.belongs(ctx, ip, domains)
	switch {
	case belongs:
		who, lasts = genuine, genuineLasts
	case broken && !b.resolverWorks(now):
		// Losing the search engines costs a site more than a robot that got through.
		who, lasts = genuine, healthLasts
	case broken:
		lasts = healthLasts
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.known) >= botsAtMost {
		b.known = map[string]remembered{}
	}
	b.known[id] = remembered{who, now.Add(lasts)}
	return who
}

func claimed(userAgent string) []string {
	userAgent = strings.ToLower(userAgent)
	for _, engine := range searchEngines {
		if containsAny(userAgent, engine.names) {
			return engine.domains
		}
	}
	return nil
}

// belongs asks for the name of the address and then for the addresses of the
// name: the first answer comes from whoever owns the address and may lie.
func (b *bots) belongs(ctx context.Context, ip string, domains []string) (yes, broken bool) {
	names, err := b.dns.LookupAddr(ctx, ip)
	if err != nil {
		return false, isBroken(err)
	}
	for _, name := range names {
		name = strings.ToLower(strings.TrimSuffix(name, "."))
		if !hasAnySuffix(name, domains) {
			continue
		}
		addresses, err := b.dns.LookupHost(ctx, name)
		if err != nil {
			broken = broken || isBroken(err)
			continue
		}
		for _, address := range addresses {
			if net.ParseIP(address).Equal(net.ParseIP(ip)) {
				return true, false
			}
		}
	}
	return false, broken
}

func isBroken(err error) bool {
	var failure *net.DNSError
	return !errors.As(err, &failure) || !failure.IsNotFound
}

// resolverWorks guards against an address whose owner makes the question about it time out.
func (b *bots) resolverWorks(now time.Time) bool {
	b.mu.Lock()
	healthy, fresh := b.healthy, now.Sub(b.healthyAt) < healthLasts
	b.mu.Unlock()
	if fresh {
		return healthy
	}
	ctx, cancel := context.WithTimeout(context.Background(), lookupPatience/3)
	defer cancel()
	_, err := b.dns.LookupHost(ctx, knownName)

	b.mu.Lock()
	defer b.mu.Unlock()
	b.healthy, b.healthyAt = err == nil, now
	return b.healthy
}

func containsAny(value string, parts []string) bool {
	for _, part := range parts {
		if strings.Contains(value, part) {
			return true
		}
	}
	return false
}

func hasAnySuffix(value string, endings []string) bool {
	for _, ending := range endings {
		if strings.HasSuffix(value, ending) {
			return true
		}
	}
	return false
}
