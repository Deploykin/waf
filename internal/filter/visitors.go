package filter

import (
	"strings"
	"sync"
	"time"
)

const (
	waitingAtMost = 20000
	addressLasts  = time.Hour
	pathsEach     = 5
	linesPerSweep = 200

	// How long a visitor may take before the check counts as failed.
	autoPatience   = 2 * time.Minute
	buttonPatience = 10 * time.Minute

	repeatEvery = 5 * time.Minute
	tallyEvery  = 5 * time.Minute
)

// visitors counts who passed the check and who did not. Those who pass are
// only counted: they are most of the visitors, and one line each would drown the log.
type visitors struct {
	log *Log

	mu       sync.Mutex
	waiting  map[string]*visitor
	tallies  map[page]*tally
	tallied  time.Time
	doubtful map[string]time.Time
}

type visitor struct {
	page            page
	client, host    string
	since, reported time.Time
	button, failed  bool
	requests        []attempt
}

type attempt struct {
	event
	times int
}

type page struct{ site, path string }

type tally struct{ auto, button, failed int }

func newVisitors(log *Log) *visitors {
	return &visitors{log: log, waiting: map[string]*visitor{}, tallies: map[page]*tally{}, tallied: time.Now(), doubtful: map[string]time.Time{}}
}

// asked remembers a request that was answered with the check.
func (v *visitors) asked(id string, p page, e event, button bool, now time.Time) {
	v.mu.Lock()
	defer v.mu.Unlock()

	e = e.kept()
	w := v.waiting[id]
	if w == nil {
		if len(v.waiting) >= waitingAtMost {
			v.tally(p).failed++
			return
		}
		w = &visitor{page: p, client: e.client, host: e.host, since: now}
		v.waiting[id] = w
	}
	w.button = w.button || button
	for i := range w.requests {
		if known := &w.requests[i]; known.method == e.method && known.path == e.path && known.code == e.code {
			known.times++
			return
		}
	}
	if len(w.requests) >= pathsEach {
		w.requests[pathsEach-1].times++
		return
	}
	w.requests = append(w.requests, attempt{e, 1})
}

func (v *visitors) passed(id, site string, button bool) {
	v.mu.Lock()
	defer v.mu.Unlock()

	p := page{site: site}
	if w := v.waiting[id]; w != nil {
		p = w.page
		if w.failed {
			v.tally(p).failed--
		}
		v.admit(w)
		delete(v.waiting, id)
	} else if len(v.waiting) < waitingAtMost {
		// The same answer once more.
		return
	}
	if button {
		v.tally(p).button++
	} else {
		v.tally(p).auto++
	}
}

// admit writes down what a rule has refused. One request of each kind is the
// one the visitor now repeats with the pass.
func (v *visitors) admit(w *visitor) {
	for _, request := range w.requests {
		if request.code != browser && request.times > 1 {
			v.log.repeat(request.event, request.times-1)
		}
	}
}

func (v *visitors) tally(p page) *tally {
	t := v.tallies[p]
	if t == nil {
		t = &tally{}
		v.tallies[p] = t
	}
	return t
}

// doubt makes the address press the button for the next hour.
func (v *visitors) doubt(client string, now time.Time) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.suspect(client, now)
}

func (v *visitors) suspect(client string, now time.Time) {
	if len(v.doubtful) < waitingAtMost {
		v.doubtful[strings.Clone(client)] = now.Add(addressLasts)
	}
}

func (v *visitors) isDoubtful(client string, now time.Time) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return now.Before(v.doubtful[client])
}

// sweep writes down those who have not passed in time and forgets the old.
func (v *visitors) sweep(now time.Time, shared func(string) bool) {
	v.mu.Lock()
	defer v.mu.Unlock()

	lines := linesPerSweep
	for id, w := range v.waiting {
		patience := autoPatience
		if w.button {
			patience = buttonPatience
		}
		if !w.failed && now.Sub(w.since) >= patience {
			w.failed = true
			v.tally(w.page).failed++
			if !shared(w.client) {
				v.suspect(w.client, now)
			}
		}
		if w.failed && now.Sub(w.reported) >= repeatEvery {
			for _, request := range w.requests {
				if lines--; lines >= 0 {
					v.log.append(request.event, request.times, now)
				} else {
					v.log.drop()
				}
			}
			w.requests, w.reported = nil, now
		}
		if now.Sub(w.since) >= addressLasts {
			delete(v.waiting, id)
		}
	}
	for client, until := range v.doubtful {
		if !now.Before(until) {
			delete(v.doubtful, client)
		}
	}
	if now.Sub(v.tallied) >= tallyEvery {
		v.flush(now)
	}
}

func (v *visitors) flush(now time.Time) {
	for p, t := range v.tallies {
		if *t != (tally{}) {
			v.log.tally(p, *t, now)
		}
	}
	clear(v.tallies)
	v.tallied = now
}

func (v *visitors) close() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.flush(time.Now())
}
