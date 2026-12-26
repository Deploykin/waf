package filter

import (
	"crypto/sha256"
	"strconv"
	"strings"
	"testing"
	"time"
)

const key = "0123456789abcdef0123456789abcdef"

func solve(seed string) string {
	for n := 0; ; n++ {
		nonce := strconv.Itoa(n)
		if sum := sha256.Sum256([]byte(seed + nonce)); sum[0] == 0 && sum[1] == 0 {
			return nonce
		}
	}
}

func TestSeed(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	me := who{"shop.ru", network("203.0.113.5"), "Firefox"}
	seed := newSeed(key, me, true, now)
	nonce := solve(seed)
	if len(seed)+len(nonce) > 55 {
		t.Fatalf("the page hashes one block of SHA-256, and %q does not fit", seed)
	}
	if got, button := checkSeed(key, me, seed, nonce, now.Add(time.Minute)); got != solved || !button {
		t.Errorf("a solved seed: %v %v", got, button)
	}
	if got, _ := checkSeed(key, me, seed, nonce, now.Add(seedLasts+time.Second)); got != stale {
		t.Errorf("an old seed: %v", got)
	}
	for name, try := range map[string]func() verdict{
		"another host":    func() verdict { v, _ := checkSeed(key, who{"x.ru", me.network, me.agent}, seed, nonce, now); return v },
		"another network": func() verdict { v, _ := checkSeed(key, who{me.host, "cb0072", me.agent}, seed, nonce, now); return v },
		"another browser": func() verdict { v, _ := checkSeed(key, who{me.host, me.network, "curl"}, seed, nonce, now); return v },
		"another key":     func() verdict { v, _ := checkSeed(strings.Repeat("x", 32), me, seed, nonce, now); return v },
		"no button":       func() verdict { v, _ := checkSeed(key, me, "a"+seed[1:], nonce, now); return v },
		"unsolved":        func() verdict { v, _ := checkSeed(key, me, seed, "x", now); return v },
		"no nonce":        func() verdict { v, _ := checkSeed(key, me, seed, "", now); return v },
		"garbage":         func() verdict { v, _ := checkSeed(key, me, "a.b.c", "1", now); return v },
	} {
		if got := try(); got != refused {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestPass(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	me := who{"shop.ru", network("203.0.113.5"), "Firefox"}
	pass := newPass(key, me, "seed", now.Add(time.Hour))
	p := &passes{}

	if !p.valid(key, me, pass, 0, now) || !p.valid(key, who{me.host, network("203.0.113.200"), me.agent}, pass, 0, now) {
		t.Error("the visitor was not recognised")
	}
	if p.valid(key, me, pass, 0, now.Add(time.Hour)) || !p.valid(key, me, pass, time.Hour, now.Add(90*time.Minute)) || p.valid(key, me, pass, time.Hour, now.Add(3*time.Hour)) {
		t.Error("the time of the pass")
	}
	for name, v := range map[string]who{"another host": {"x.ru", me.network, me.agent}, "another browser": {me.host, me.network, "curl"}} {
		if p.valid(key, v, pass, 0, now) {
			t.Errorf("%s got through", name)
		}
	}
	for _, forged := range []string{"", "a", "zzzzzz." + strings.SplitN(pass, ".", 2)[1], pass + "x", strings.Replace(pass, "."+me.network+".", ".-.", 1)} {
		if p.valid(key, me, forged, 0, now) {
			t.Errorf("forged pass %q got through", forged)
		}
	}
	if newPass(key, me, "seed", now) != newPass(key, me, "seed", now) {
		t.Error("one seed gave two passes")
	}
}

func TestPassMovesWithItsOwnerButIsNotShared(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	pass := newPass(key, who{"shop.ru", network("203.0.113.5"), "Firefox"}, "seed", now.Add(time.Hour))
	p := &passes{}
	from := func(ip string) bool { return p.valid(key, who{"shop.ru", network(ip), "Firefox"}, pass, 0, now) }

	for i := range moves {
		if ip := "198.51." + strconv.Itoa(i) + ".1"; !from(ip) || !from(ip) {
			t.Errorf("move %d was refused", i)
		}
	}
	if from("2001:db8::1") {
		t.Error("a pass is used from too many networks")
	}
	if !from("203.0.113.7") || !from("198.51.0.200") {
		t.Error("the known networks must keep working")
	}
	if !p.valid(key, who{"shop.ru", "", "Firefox"}, pass, 0, now) {
		t.Error("behind a balancer the network is unknown and does not count")
	}
}

func TestPassOfASharedAddressIsNotForEverybody(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	pass := newPass(key, who{"shop.ru", "", "Firefox"}, "seed", now.Add(time.Hour))
	p, let := &passes{}, 0
	for i := range 50 {
		if p.valid(key, who{"shop.ru", network("198.18." + strconv.Itoa(i) + ".1"), "Firefox"}, pass, 0, now) {
			let++
		}
	}
	if let != moves {
		t.Errorf("used from %d networks", let)
	}
}

func TestNetwork(t *testing.T) {
	for ip, want := range map[string]string{"203.0.113.5": "cb0071", "::ffff:203.0.113.5": "cb0071", "2001:db8:1:2::3": "20010db80001", "nonsense": ""} {
		if got := network(ip); got != want {
			t.Errorf("%s is in %q, expected %q", ip, got, want)
		}
	}
}

// The panel signs its probe the same way: App\Support\Waf\Probe.
func TestProbeOfThePanel(t *testing.T) {
	const probe = "txgfyo.o-sXmP-q9Uh9Mh5YMVKYjw"
	until, _ := unstamp("txgfyo")
	if !validProbe(key, "site-1", "txgfyo."+sign(key, "probe", "site-1", "txgfyo"), until.Add(-time.Second)) || validProbe(key, "site-1", "txgfyo."+sign(key, "probe", "site-1", "txgfyo"), until) {
		t.Error("the time of the probe")
	}
	if validProbe(key, "site-1", "txgfyp."+sign(key, "probe", "site-1", "txgfyo"), until.Add(-time.Minute)) || validProbe(key, "site-1", "", until) ||
		validProbe(key, "site-2", "txgfyo."+sign(key, "probe", "site-1", "txgfyo"), until.Add(-time.Second)) {
		t.Error("a forged probe got through")
	}
	if got := "txgfyo." + sign(key, "probe", "site-1", "txgfyo"); got != probe {
		t.Errorf("the panel signs %s", got)
	}
}
