// Package filter answers nginx: let the request through or not.
package filter

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"runtime/debug"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Deploykin/waf/internal/engine"
	"github.com/Deploykin/waf/internal/policy"
)

const (
	passLocation = "@deploykin_waf_pass"

	// Together with the body limit this is what bounds the memory.
	parallel = 3
	patience = 300 * time.Millisecond
)

type Config struct {
	RulesFile, PolicyFile, Version string
	// RequestsFile is empty when there is nowhere to keep whole requests.
	RequestsFile string
	BodyLimit    int64
}

type state struct {
	engine *engine.Engine
	policy *policy.Policy
}

type Filter struct {
	config   Config
	log      *Log
	slots    chan struct{}
	started  time.Time
	state    atomic.Pointer[state]
	passes   passes
	bots     *bots
	visitors *visitors
	requests *Requests
	limits   *limits

	checked, blocked, watched, unchecked, asked, limited atomic.Int64
}

func New(config Config, log *Log) (*Filter, error) {
	f := &Filter{config: config, log: log, requests: NewRequests(config.RequestsFile), slots: make(chan struct{}, parallel), started: time.Now(), bots: newBots(), visitors: newVisitors(log), limits: newLimits(log)}
	return f, f.Reload()
}

// Run keeps count of the visitors until the context ends.
func (f *Filter) Run(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			f.visitors.close()
			f.limits.finish(time.Now())
			return
		case now := <-ticker.C:
			f.visitors.sweep(now, f.state.Load().policy.IsShared)
			f.limits.sweep(now)
		}
	}
}

// Reload swaps rules and policy together, or changes nothing if either is broken.
func (f *Filter) Reload() error {
	rules, err := engine.Load(f.config.RulesFile)
	if err != nil {
		return err
	}
	chosen, err := policy.Load(f.config.PolicyFile)
	if err != nil {
		return err
	}
	f.state.Store(&state{engine: rules, policy: chosen})
	if f.config.RequestsFile != "" && !chosen.Details {
		f.requests.Clear()
	}
	return nil
}

func (f *Filter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	now := f.state.Load()
	q := read(r)
	site := now.policy.Site(q.site)
	if q.path == checkPath && site.Asks() {
		f.receive(w, q, now, site)
		return
	}
	if now.policy.IsTrusted(q.client) {
		pass(w)
		return
	}

	// First of all: a flood must not cost more than a look at who it is from.
	counted := q.check && site.Limit.Covers(q.path)
	if counted && f.stops(w, q, now, site) {
		return
	}

	if now.policy.Details && f.config.RequestsFile != "" {
		q.draft = &draft{}
		w = &witness{w, q.draft}
		defer func() { f.requests.write(q) }()
	}

	pages := []string{}
	if q.check {
		pages = append(pages, q.path)
	}
	var doubts []engine.Match
	if q.rules && (!site.Idle() || site.Asks()) {
		matches, from := f.inspect(q, now, site)
		pages = append(pages, from.checked(site.Check)...)
		refused := false
		if doubts, refused = f.judge(q, now, site, matches); refused {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		if !counted && from.limited(site.Limit) && f.stops(w, q, now, site) {
			return
		}
	}
	f.decide(w, q, now, site, doubts, pages)
}

// origin is the pages a Livewire request was made from. An unclear one may be from any of them.
type origin struct {
	pages   []string
	unclear bool
}

func (o origin) checked(check policy.Check) []string {
	if o.unclear {
		return check.Pages
	}
	return o.pages
}

func (o origin) limited(limit policy.Limit) bool {
	if limit.Scope != policy.Pages {
		return false
	}
	return o.unclear || slices.ContainsFunc(o.pages, limit.Covers)
}

// inspect shows the request to the rules, and tells what pages a Livewire request came from.
func (f *Filter) inspect(q request, now *state, site policy.Site) (matches []engine.Match, from origin) {
	complete := false
	matters := site.Check.Scope == policy.Pages || site.Check.Scope == policy.Website || site.Limit.Scope == policy.Pages
	look := func(head []byte) {
		if q.draft != nil {
			// The head goes back to the pool before the request is written down.
			q.draft.head = bytes.Clone(head)
		}
		if matters {
			pages, known := livewirePages(q.Request, q.path, head)
			from = origin{pages, !known}
		}
	}
	select {
	case f.slots <- struct{}{}:
		matches, complete = now.engine.Inspect(q.Request, q.client, q.host, f.config.BodyLimit, now.policy.Code, look, func() { <-f.slots })
	case <-time.After(patience):
		// Flooding the filter must not be the way around it, nor may it stop the
		// visitors: the exploits are still looked for, the other rules are not.
		matches = engine.Exploits(q.Request, nil)
		from.unclear = matters && q.Method == http.MethodPost && isLivewire(q.Request, q.path)
	}
	if complete {
		f.checked.Add(1)
	} else {
		f.unchecked.Add(1)
	}
	return matches, from
}

// judge does what the site has chosen for the rules that were broken. doubts are
// left to the browser check.
func (f *Filter) judge(q request, now *state, site policy.Site, matches []engine.Match) (doubts []engine.Match, refused bool) {
	var block *engine.Match
	ban := false
	watch, blocks := []engine.Match{}, []engine.Match{}
	for i, match := range matches {
		switch site.Mode(match.Code, q.path) {
		case policy.Block:
			blocks = append(blocks, match)
			bans := now.policy.Bans(match.Code, q.client)
			if block == nil || (bans && !ban) {
				block, ban = &matches[i], bans
			}
		case policy.Ask:
			doubts = append(doubts, match)
		case policy.Watch:
			watch = append(watch, match)
		}
	}
	if (block != nil || len(doubts)+len(watch) > 0) && !now.policy.IsShared(q.client) {
		f.visitors.doubt(q.client, time.Now())
	}

	if block != nil {
		f.blocked.Add(1)
		e := q.event(block.Code, blocked)
		e.id, e.ban = block.ID, ban
		f.log.write(e)
		q.draft.note(blocked, blocks...)
		q.draft.note(watched, append(doubts, watch...)...)
		return nil, true
	}
	if len(watch) > 0 {
		f.watched.Add(1)
	}
	f.report(q, watch, watched)
	return doubts, false
}

func pass(w http.ResponseWriter) {
	w.Header().Set("X-Accel-Redirect", passLocation)
}

type Status struct {
	Version       string `json:"version"`
	Coraza        string `json:"coraza"`
	RulesVersion  string `json:"rules_version"`
	PolicyVersion string `json:"policy_version"`
	StartedAt     string `json:"started_at"`
	Checked       int64  `json:"checked"`
	Blocked       int64  `json:"blocked"`
	Watched       int64  `json:"watched"`
	Unchecked     int64  `json:"unchecked"`
	Asked         int64  `json:"asked"`
	Limited       int64  `json:"limited"`
	DroppedLines  int64  `json:"dropped_lines"`
}

// Status answers on a socket of its own. /limit?site= tells what goes on at a site right now.
func (f *Filter) Status() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		now := f.state.Load()
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/limit" {
			_ = json.NewEncoder(w).Encode(f.limits.live(r.URL.Query().Get("site"), time.Now()))
			return
		}
		_ = json.NewEncoder(w).Encode(Status{
			Version:       f.config.Version,
			Coraza:        CorazaVersion(),
			RulesVersion:  now.engine.Version,
			PolicyVersion: now.policy.Version,
			StartedAt:     f.started.UTC().Format(time.RFC3339),
			Checked:       f.checked.Load(),
			Blocked:       f.blocked.Load(),
			Watched:       f.watched.Load(),
			Unchecked:     f.unchecked.Load(),
			Asked:         f.asked.Load(),
			Limited:       f.limited.Load(),
			DroppedLines:  f.log.Dropped(),
		})
	})
}

func CorazaVersion() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	for _, dep := range info.Deps {
		if dep.Path == "github.com/corazawaf/coraza/v3" {
			return strings.TrimPrefix(dep.Version, "v")
		}
	}
	return ""
}
