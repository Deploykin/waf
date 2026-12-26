package filter

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	cookiePass = "dk_pass"
	// Asks nginx to send the next page of a visitor here: a background request
	// needed the check and could not show it.
	cookieOwed = "dk_ask"

	// A solution starts with this many zero bits: a moment for a browser, and a price for a million requests.
	zeroBits    = 16
	seedLasts   = 10 * time.Minute
	graceAtMost = 24 * time.Hour

	// Networks one pass may be used from besides its own: people change Wi-Fi for mobile, botnets have thousands.
	moves    = 3
	moversAt = 20000
)

// who is what a pass is tied to. An empty network is an address shared by many visitors.
type who struct {
	host, network, agent string
}

// network is the neighbourhood of an address: providers change the rest of it on the go.
func network(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	addr = addr.Unmap()
	bits := 24
	if addr.Is6() {
		bits = 48
	}
	prefix, err := addr.Prefix(bits)
	if err != nil {
		return ""
	}
	return hex.EncodeToString(prefix.Addr().AsSlice()[:bits/8])
}

func sign(key string, parts ...string) string {
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(strings.Join(parts, "\n")))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:16])
}

func same(a, b string) bool { return hmac.Equal([]byte(a), []byte(b)) }

func random(bytes int) string {
	raw := make([]byte, bytes)
	_, _ = rand.Read(raw)
	return base64.RawURLEncoding.EncodeToString(raw)
}

func stamp(t time.Time) string { return strconv.FormatInt(t.Unix(), 36) }

func unstamp(value string) (time.Time, bool) {
	seconds, err := strconv.ParseInt(value, 36, 64)
	return time.Unix(seconds, 0), err == nil
}

// newSeed is the task of a visitor. Nothing is stored about it: whoever brings it back brings the signature too.
func newSeed(key string, v who, button bool, now time.Time) string {
	kind := "a"
	if button {
		kind = "b"
	}
	body := kind + "." + stamp(now) + "." + random(6)
	return body + "." + sign(key, "seed", body, v.host, v.network, v.agent)
}

type verdict int

const (
	refused verdict = iota
	stale
	solved
)

func checkSeed(key string, v who, seed, nonce string, now time.Time) (result verdict, button bool) {
	parts := strings.Split(seed, ".")
	if len(parts) != 4 || !same(parts[3], sign(key, "seed", strings.Join(parts[:3], "."), v.host, v.network, v.agent)) {
		return refused, false
	}
	button = parts[0] == "b"
	issued, ok := unstamp(parts[1])
	if !ok || now.Sub(issued) > seedLasts {
		return stale, button
	}
	if len(nonce) == 0 || len(nonce) > 12 {
		return refused, button
	}
	sum := sha256.Sum256([]byte(seed + nonce))
	if sum[0] != 0 || sum[1] != 0 {
		return refused, button
	}
	return solved, button
}

// newPass turns a solved seed into a pass. One seed gives one pass, however often it is sent.
func newPass(key string, v who, seed string, expires time.Time) string {
	id := sign(key, "id", seed)[:11]
	network := v.network
	if network == "" {
		network = "-"
	}
	body := stamp(expires) + "." + id + "." + network
	return body + "." + sign(key, "pass", body, v.host, v.agent)
}

type passes struct {
	mu     sync.Mutex
	movers map[string][]string
}

// valid accepts a pass past its time for as long as grace says: a form that
// was being filled in must still go through.
func (p *passes) valid(key string, v who, pass string, grace time.Duration, now time.Time) bool {
	parts := strings.Split(pass, ".")
	if len(parts) != 4 || !same(parts[3], sign(key, "pass", strings.Join(parts[:3], "."), v.host, v.agent)) {
		return false
	}
	expires, ok := unstamp(parts[0])
	if !ok || !now.Before(expires.Add(grace)) {
		return false
	}
	return v.network == "" || parts[2] == v.network || p.moved(parts[1], v.network)
}

func (p *passes) moved(id, network string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	seen := p.movers[id]
	for _, known := range seen {
		if known == network {
			return true
		}
	}
	if len(seen) >= moves {
		return false
	}
	if p.movers == nil || len(p.movers) >= moversAt {
		p.movers = map[string][]string{}
	}
	p.movers[strings.Clone(id)] = append(seen, network)
	return true
}

// validProbe recognises the monitoring of the panel, which signs its requests to a site.
func validProbe(key, site, probe string, now time.Time) bool {
	expires, signature, ok := strings.Cut(probe, ".")
	if !ok || !same(signature, sign(key, "probe", site, expires)) {
		return false
	}
	until, ok := unstamp(expires)
	return ok && now.Before(until)
}
