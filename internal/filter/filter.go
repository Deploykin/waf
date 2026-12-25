// Package filter answers nginx: let the request through or not.
package filter

import (
	"encoding/json"
	"net/http"
	"runtime/debug"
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
	BodyLimit                      int64
}

type state struct {
	engine *engine.Engine
	policy *policy.Policy
}

type Filter struct {
	config  Config
	log     *Log
	slots   chan struct{}
	started time.Time
	state   atomic.Pointer[state]

	checked, blocked, watched, unchecked atomic.Int64
}

func New(config Config, log *Log) (*Filter, error) {
	f := &Filter{config: config, log: log, slots: make(chan struct{}, parallel), started: time.Now()}
	return f, f.Reload()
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
	return nil
}

func (f *Filter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	now := f.state.Load()
	client := r.Header.Get("X-Deploykin-Client")
	host := r.Header.Get("X-Deploykin-Host")
	siteID := r.Header.Get("X-Deploykin-Site")
	for _, own := range []string{"X-Deploykin-Client", "X-Deploykin-Host", "X-Deploykin-Site"} {
		r.Header.Del(own)
	}

	site := now.policy.Site(siteID)
	if site.Idle() || now.policy.IsTrusted(client) {
		pass(w)
		return
	}

	path := policy.CleanPath(r.RequestURI)
	var matches []engine.Match
	complete := false
	select {
	case f.slots <- struct{}{}:
		matches, complete = now.engine.Inspect(r, client, host, f.config.BodyLimit, now.policy.Code, func() { <-f.slots })
	case <-time.After(patience):
		// Flooding the filter must not be the way around it, nor may it stop the
		// visitors: the exploits are still looked for, the other rules are not.
		matches = engine.Exploits(r, nil)
	}
	if complete {
		f.checked.Add(1)
	} else {
		f.unchecked.Add(1)
	}

	var block *engine.Match
	ban := false
	watched := []engine.Match{}
	for i, match := range matches {
		switch site.Mode(match.Code, path) {
		case policy.Block:
			bans := now.policy.Bans(match.Code, client)
			if block == nil || (bans && !ban) {
				block, ban = &matches[i], bans
			}
		case policy.Watch:
			watched = append(watched, match)
		}
	}

	e := event{client: client, site: siteID, host: host, method: r.Method, path: path}
	if block != nil {
		f.blocked.Add(1)
		e.code, e.id, e.blocked, e.ban = block.Code, block.ID, true, ban
		f.log.write(e)
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	if len(watched) > 0 {
		f.watched.Add(1)
	}
	for _, match := range watched {
		e.code, e.id = match.Code, match.ID
		f.log.write(e)
	}
	pass(w)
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
	DroppedLines  int64  `json:"dropped_lines"`
}

func (f *Filter) Status() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		now := f.state.Load()
		w.Header().Set("Content-Type", "application/json")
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
