package filter

import (
	"cmp"
	"hash/fnv"
	"io"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Deploykin/waf/internal/policy"
)

const (
	// These bound the memory: whoever comes above them is not counted.
	addressesAtMost = 50000
	// Of the rest only the numbers are kept, not what they asked for.
	detailedAtMost  = 1000
	pathsEachAtMost = 50
	agentsAtMost    = 30
	namedInAReport  = 5

	// One address with many passes may be an office, but not a crowd of any size:
	// a pass is cheap for a program written to get them.
	crowdFactor = 10

	checksBeforeRefusal = 10
	guestsAtMost        = 100
	guestsInAll         = 200000
	refusalsBeforeBan   = 100
	ladderLasts         = 10 * time.Minute
	// Fail2Ban starts a process for every ban.
	bansPerSecond = 5
	// Fail2Ban needs a second or two to ban, and the address goes on until then.
	banTakes = time.Minute

	reportEvery     = 5 * time.Minute
	quietFor        = time.Minute
	reportsPerSweep = 200
	reportsAtTheEnd = 2000
	flowEvery       = 5 * time.Minute

	pointLasts = 5 * time.Second
	points     = 120
	rowsShown  = 10
)

// The name of the limit where a rule would be.
const tooOften = "rate"

type step int

const (
	within step = iota
	toCheck
	toRefuse
)

// limits counts how often every address asks for the pages of a site.
type limits struct {
	log *Log

	mu        sync.Mutex
	addresses map[string]*address
	holders   map[string]*holder
	flows     map[string]*flow
	detailed  int
	// guests is how many of them all the addresses remember.
	guests int
	bans   limiter
}

// visit is one request that is counted.
type visit struct {
	site, host, client, method, path, agent string
	// holder is the pass of the visitor: everybody who has one is counted apart.
	holder string
	// opens is a page the visitor could see the check on.
	opens bool
}

type bucket struct {
	tokens float64
	at     time.Time
}

func (b *bucket) fill(rate, size float64, now time.Time) {
	if b.at.IsZero() {
		b.tokens = size
	} else if passed := now.Sub(b.at).Seconds(); passed > 0 {
		b.tokens = min(size, b.tokens+passed*rate)
	}
	b.at = now
}

func (b *bucket) take(rate, size float64, now time.Time) bool {
	b.fill(rate, size, now)
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// wait is how long to stay away for a page to open together with what it asks for.
func (b *bucket) wait(rate, size float64) time.Duration {
	seconds := math.Ceil((min(size, max(1, size/4)) - b.tokens) / rate)
	return time.Duration(min(3600, max(5, seconds))) * time.Second
}

func (b *bucket) isFull(rate, size float64, now time.Time) bool {
	return b.at.IsZero() || b.tokens+now.Sub(b.at).Seconds()*rate >= size
}

// holder is one visitor who has passed the check.
type holder struct {
	bucket
	rate, size float64
}

// terms are the part of the limit an address is counted by.
type terms struct {
	mode             policy.Mode
	rate, per, burst int64
	check, ban       bool
}

func (t terms) perSecond() float64 { return float64(t.rate) / float64(t.per) }

// size is how much may come at once after a quiet time.
func (t terms) size() float64 { return float64(t.rate + t.burst) }

type address struct {
	site, client string
	limit        terms
	own, crowd   bucket
	seen         time.Time

	window   int64
	inWindow int64

	// Where on the ladder it stands. Starts anew after ladderLasts.
	since           time.Time
	shown, refusals int
	banned          time.Time
	// guests are the browsers that would have been checked, while the limit only watches.
	guests map[uint64]struct{}

	// What was already told about it in this hour, see flow.
	hour int64
	told [3]bool

	report *report
	// done is what the reports of this hour have already told.
	done *LiveRow
}

// report is what an address that went over the limit has done since the last such report.
type report struct {
	Site  string      `json:"site"`
	Host  string      `json:"host"`
	IP    string      `json:"ip"`
	Mode  policy.Mode `json:"mode"`
	Limit [3]int64    `json:"limit"`
	First int64       `json:"first"`
	Last  int64       `json:"last"`
	// Peak is the most requests in one period of the limit.
	Peak int64 `json:"peak"`
	// Times is how many requests were over the limit: Checks and Refusals together.
	Times    int64 `json:"times"`
	Checks   int64 `json:"checks"`
	Solved   int64 `json:"solved"`
	Refusals int64 `json:"refusals"`
	Bans     int64 `json:"bans"`
	// Requests is all of them since the first over the limit. Pages and Agents are of these.
	Requests int64 `json:"requests"`

	CheckedAt int64 `json:"checked_at,omitempty"`
	SolvedAt  int64 `json:"solved_at,omitempty"`
	RefusedAt int64 `json:"refused_at,omitempty"`
	// BannedAt is of the last ban, the rest are of the first time.
	BannedAt int64 `json:"banned_at,omitempty"`
	// Ended is where the address stood when the report was written: check, solved, refused or ban.
	Ended string `json:"ended"`

	Method   string    `json:"method"`
	Path     string    `json:"path"`
	Paths    int       `json:"paths"`
	Pages    []counted `json:"pages"`
	Browsers int       `json:"browsers"`
	Agents   []counted `json:"agents"`

	since     time.Time
	paths     map[string]int64
	agents    map[string]int64
	unfolding bool
}

type counted struct {
	Name  string `json:"name"`
	Times int64  `json:"times"`
}

// flow is all the counted requests of a site together.
type flow struct {
	Site string      `json:"site"`
	Mode policy.Mode `json:"mode"`
	At   int64       `json:"at"`
	// Came and Over are of the busiest second.
	Came     int64 `json:"came"`
	Over     int64 `json:"over"`
	Requests int64 `json:"requests"`
	Stopped  int64 `json:"stopped"`
	// Shared came from a balancer or a CDN, so nobody knows whose they were.
	Shared int64 `json:"shared"`
	// How many addresses have got to each step in this hour for the first time.
	Checked int64 `json:"checked"`
	Refused int64 `json:"refused"`
	Banned  int64 `json:"banned"`

	second     int64
	came, over int64
	points     [points][2]int64
	point      int64
	seen       time.Time
}

func newLimits(log *Log) *limits {
	return &limits{log: log, addresses: map[string]*address{}, holders: map[string]*holder{}, flows: map[string]*flow{}, bans: newLimiter(bansPerSecond, bansPerSecond)}
}

// neighbour is what one visitor is counted by: a provider gives a whole /64 of IPv6 to each.
func neighbour(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil || addr.Unmap().Is4() {
		return ip
	}
	prefix, err := addr.WithZone("").Prefix(64)
	if err != nil {
		return ip
	}
	return prefix.String()
}

// saw adds a request nobody is counted by.
func (l *limits) saw(site string, mode policy.Mode, shared bool, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	f := l.flow(site, mode, now)
	f.add(now)
	if shared {
		f.Shared++
	}
}

// take counts a request, and tells what to do with it and for how long the visitor has to wait.
func (l *limits) take(v visit, limit terms, now time.Time) (step, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()

	f := l.flow(v.site, limit.mode, now)
	f.add(now)
	a := l.address(v, limit, now)
	if a == nil {
		return within, 0
	}
	a.tick(now)

	guest := fingerprint(v.agent)
	if _, known := a.guests[guest]; known && limit.mode == policy.Watch && v.holder == "" {
		// Whether it would have passed is not known. If it would not, it soon runs out of this one too.
		v.holder = a.client + " " + strconv.FormatUint(guest, 36)
	}

	rate, size := limit.perSecond(), limit.size()
	short, fits := &a.own, false
	if h := l.holder(v, rate, size); h != nil {
		if fits = h.take(rate, size, now); fits {
			fits = a.crowd.take(rate*crowdFactor, size*crowdFactor, now)
		}
		short = &h.bucket
	} else {
		fits = a.own.take(rate, size, now)
	}
	if fits {
		a.note(v)
		return within, 0
	}

	f.exceed()
	l.open(a, v, now)
	a.note(v)
	return l.climb(a, f, v, now), short.wait(rate, size)
}

// climb moves the address up the ladder: the check, the refusals, the ban.
func (l *limits) climb(a *address, f *flow, v visit, now time.Time) step {
	if now.Sub(a.since) > ladderLasts {
		a.since, a.shown, a.refusals = now, 0, 0
		l.forgetGuests(a)
	}
	r := a.report
	r.Times++
	r.Last = now.Unix()

	if a.limit.check && v.opens && v.holder == "" && l.mayCheck(a) {
		a.shown++
		if a.limit.mode == policy.Watch {
			l.remember(a, fingerprint(v.agent))
		}
		r.Checks++
		r.Ended = "check"
		mark(&r.CheckedAt, now)
		a.tell(0, &f.Checked)
		return toCheck
	}

	a.refusals++
	r.Refusals++
	r.Ended = "refused"
	mark(&r.RefusedAt, now)
	a.tell(1, &f.Refused)
	if a.limit.ban && a.refusals >= refusalsBeforeBan && now.Sub(a.banned) >= banTakes && (a.limit.mode == policy.Watch || l.bans.allows("", now)) {
		a.refusals, a.banned = 0, now
		r.Bans++
		r.BannedAt = now.Unix()
		a.tell(2, &f.Banned)
		if a.limit.mode == policy.Block {
			l.log.append(event{client: v.client, site: v.site, host: v.host, method: v.method, path: v.path, code: tooOften, outcome: banned, ban: true}, 1, now)
		}
	}
	return toRefuse
}

func (l *limits) mayCheck(a *address) bool {
	if a.limit.mode == policy.Watch {
		return len(a.guests) < guestsAtMost && l.guests < guestsInAll
	}
	return a.shown < checksBeforeRefusal
}

func (l *limits) remember(a *address, guest uint64) {
	if a.guests == nil {
		a.guests = map[uint64]struct{}{}
	}
	before := len(a.guests)
	a.guests[guest] = struct{}{}
	l.guests += len(a.guests) - before
}

func (l *limits) forgetGuests(a *address) {
	l.guests -= len(a.guests)
	a.guests = nil
}

func fingerprint(agent string) uint64 {
	hash := fnv.New64a()
	_, _ = io.WriteString(hash, agent)
	return hash.Sum64()
}

func mark(at *int64, now time.Time) {
	if *at == 0 {
		*at = now.Unix()
	}
}

// solved forgets the checks shown to the address: somebody behind it is a person.
func (l *limits) solved(site, client string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	a := l.addresses[site+" "+neighbour(client)]
	if a == nil || a.shown == 0 {
		return
	}
	a.shown = 0
	if a.report == nil {
		// The check was shown before the last report.
		l.open(a, visit{site: a.site, client: a.client}, now)
	}
	a.report.Solved++
	a.report.Ended = "solved"
	a.report.Last = now.Unix()
	mark(&a.report.SolvedAt, now)
}

func (l *limits) address(v visit, limit terms, now time.Time) *address {
	id := v.site + " " + neighbour(v.client)
	a := l.addresses[id]
	if a == nil {
		if len(l.addresses) >= addressesAtMost {
			return nil
		}
		a = &address{site: strings.Clone(cut(v.site, 64)), since: now}
		l.addresses[id] = a
	}
	if a.client != v.client {
		a.client = strings.Clone(cut(v.client, 64))
	}
	if a.limit != limit {
		l.close(a, now)
		a.limit, a.own, a.crowd, a.window, a.inWindow = limit, bucket{}, bucket{}, 0, 0
	}
	a.seen = now
	if hour := now.Unix() / 3600; a.hour != hour {
		l.close(a, now)
		a.hour, a.told, a.done = hour, [3]bool{}, nil
	}
	return a
}

// holder is nil when the visitor has no pass, or when there are too many of them to count apart.
func (l *limits) holder(v visit, rate, size float64) *holder {
	if v.holder == "" {
		return nil
	}
	id := v.site + " " + v.holder
	h := l.holders[id]
	if h == nil {
		if len(l.holders) >= addressesAtMost {
			return nil
		}
		h = &holder{}
		l.holders[strings.Clone(id)] = h
	}
	h.rate, h.size = rate, size
	return h
}

func (a *address) tick(now time.Time) {
	if window := now.Unix() / a.limit.per; a.window != window {
		a.window, a.inWindow = window, 0
	}
	a.inWindow++
	if a.report != nil {
		a.report.Peak = max(a.report.Peak, a.inWindow)
	}
}

// tell counts the address among those who have got to the step, once an hour.
func (a *address) tell(what int, count *int64) {
	if !a.told[what] {
		a.told[what] = true
		*count++
	}
}

func (l *limits) open(a *address, v visit, now time.Time) {
	if a.report != nil {
		return
	}
	a.report = &report{
		Site: a.site, Host: strings.Clone(cut(v.host, 255)), IP: a.client, Mode: a.limit.mode,
		Limit: [3]int64{a.limit.rate, a.limit.per, a.limit.burst},
		First: now.Unix(), Last: now.Unix(), Peak: a.inWindow, since: now,
		Method: strings.Clone(cut(v.method, 16)), Path: strings.Clone(cut(v.path, 255)),
	}
	if l.detailed < detailedAtMost {
		l.detailed++
		a.report.unfolding = true
		a.report.paths, a.report.agents = map[string]int64{}, map[string]int64{}
	}
}

// note remembers what an address over the limit asks for, and with what browser.
func (a *address) note(v visit) {
	r := a.report
	if r == nil {
		return
	}
	r.Requests++
	if r.unfolding {
		add(r.paths, cut(v.method, 16)+" "+cut(v.path, 255), pathsEachAtMost)
		add(r.agents, cut(v.agent, 255), agentsAtMost)
	}
}

func add(counts map[string]int64, name string, limit int) {
	if _, known := counts[name]; !known {
		if len(counts) >= limit {
			return
		}
		name = strings.Clone(name)
	}
	counts[name]++
}

// close writes the report down and starts without one.
func (l *limits) close(a *address, now time.Time) {
	r := a.report
	if r == nil {
		return
	}
	a.report = nil
	if r.unfolding {
		l.detailed--
	}
	r.sum()
	a.done = a.done.with(r)
	l.log.record("limit", r, now)
}

// sum names the pages and the browsers the most requests were for.
func (r *report) sum() {
	r.Pages, r.Agents = most(r.paths), most(r.agents)
	r.Paths, r.Browsers = len(r.paths), len(r.agents)
	if len(r.Pages) > 0 {
		r.Method, r.Path, _ = strings.Cut(r.Pages[0].Name, " ")
	}
}

func most(counts map[string]int64) []counted {
	list := make([]counted, 0, len(counts))
	for name, times := range counts {
		list = append(list, counted{name, times})
	}
	slices.SortFunc(list, func(a, b counted) int {
		return cmp.Or(cmp.Compare(b.Times, a.Times), cmp.Compare(a.Name, b.Name))
	})
	return list[:min(len(list), namedInAReport)]
}

func (l *limits) flow(site string, mode policy.Mode, now time.Time) *flow {
	f := l.flows[site]
	if f == nil {
		site = strings.Clone(cut(site, 64))
		f = &flow{Site: site, Mode: mode, At: now.Unix()}
		l.flows[site] = f
	}
	// One line must not span two of the periods the panel draws, or tell of the let through as of the stopped.
	if f.Mode != mode || now.Unix()/int64(flowEvery.Seconds()) != f.At/int64(flowEvery.Seconds()) {
		l.write(f, now)
		f.Mode = mode
	}
	return f
}

func (l *limits) write(f *flow, now time.Time) {
	f.settle()
	if f.Requests > 0 {
		l.log.record("flow", f, now)
	}
	*f = flow{Site: f.Site, Mode: f.Mode, At: now.Unix(), points: f.points, point: f.point, seen: f.seen}
}

func (f *flow) add(now time.Time) {
	if second := now.Unix(); f.second != second {
		f.settle()
		f.second = second
	}
	f.seen = now
	f.came++
	f.Requests++
	f.turn(now)
	f.points[f.point%points][0]++
}

func (f *flow) exceed() {
	f.over++
	f.Stopped++
	f.points[f.point%points][1]++
}

func (f *flow) settle() {
	if f.came > f.Came || (f.came == f.Came && f.over > f.Over) {
		f.Came, f.Over = f.came, f.over
	}
	f.came, f.over = 0, 0
}

// turn clears the points nobody came in.
func (f *flow) turn(now time.Time) {
	point := now.Unix() / int64(pointLasts.Seconds())
	// The clock was set back. A request may also be a moment late, and that is nothing.
	if point < f.point-1 {
		f.points, f.point = [points][2]int64{}, point
	}
	for next := max(f.point+1, point-points+1); next <= point; next++ {
		f.points[next%points] = [2]int64{}
	}
	f.point = max(f.point, point)
}

// sweep writes down what has gathered and forgets those who have gone quiet.
func (l *limits) sweep(now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()

	lines := reportsPerSweep
	for id, a := range l.addresses {
		if r := a.report; r != nil {
			due := now.Sub(r.since) >= reportEvery || now.Unix()-r.Last >= int64(quietFor.Seconds()) || now.Unix()/3600 != a.hour
			if due && lines > 0 {
				lines--
				l.close(a, now)
			}
		}
		if a.isForgotten(now) {
			l.forgetGuests(a)
			delete(l.addresses, id)
		}
	}
	for id, h := range l.holders {
		if h.isFull(h.rate, h.size, now) {
			delete(l.holders, id)
		}
	}
	for site, f := range l.flows {
		if now.Unix()/int64(flowEvery.Seconds()) != f.At/int64(flowEvery.Seconds()) {
			l.write(f, now)
		}
		if now.Sub(f.seen) > time.Hour {
			delete(l.flows, site)
		}
	}
}

// isForgotten reports an address that would be counted the same way if it came for the first time.
func (a *address) isForgotten(now time.Time) bool {
	climbs := (a.shown > 0 || a.refusals > 0) && now.Sub(a.since) <= ladderLasts
	told := a.told != [3]bool{} && now.Unix()/3600 == a.hour
	return a.report == nil && !climbs && !told && now.Sub(a.seen) > quietFor &&
		a.own.isFull(a.limit.perSecond(), a.limit.size(), now) &&
		a.crowd.isFull(a.limit.perSecond()*crowdFactor, a.limit.size()*crowdFactor, now)
}

// finish writes down what is left before the filter stops.
func (l *limits) finish(now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	lines := reportsAtTheEnd
	for _, a := range l.addresses {
		if a.report != nil && lines > 0 {
			lines--
			l.close(a, now)
		}
	}
	for _, f := range l.flows {
		l.write(f, now)
	}
}

// Live is what goes on at a site right now.
type Live struct {
	At int64 `json:"at"`
	// Step is how many seconds each of the points lasts: how many requests came, and how many were over.
	Step   int64            `json:"step"`
	Points [points][2]int64 `json:"points"`
	// Open are the addresses of the last minute that keep to the limit.
	Open int `json:"open"`
	// The rest have gone over it in this hour.
	Checked int       `json:"checked"`
	Refused int       `json:"refused"`
	Banned  int       `json:"banned"`
	Rows    []LiveRow `json:"rows"`
}

type LiveRow struct {
	IP     string   `json:"ip"`
	Limit  [3]int64 `json:"limit"`
	Peak   int64    `json:"peak"`
	Method string   `json:"method"`
	Path   string   `json:"path"`
	Paths  int      `json:"paths"`
	Agent  string   `json:"agent"`
	// AgentTimes tells an office, where a few browsers ask most, from a program that calls itself anew each time.
	AgentTimes int64 `json:"agent_times"`
	Browsers   int   `json:"browsers"`
	Requests   int64 `json:"requests"`
	Times      int64 `json:"times"`
	Checks     int64 `json:"checks"`
	Solved     int64 `json:"solved"`
	Refusals   int64 `json:"refusals"`
	Bans       int64 `json:"bans"`
	BannedAt   int64 `json:"banned_at"`
	Last       int64 `json:"last"`
}

func (l *limits) live(site string, now time.Time) Live {
	l.mu.Lock()
	defer l.mu.Unlock()

	live := Live{At: now.Unix(), Step: int64(pointLasts.Seconds()), Rows: []LiveRow{}}
	if f := l.flows[site]; f != nil {
		f.turn(now)
		for i := range live.Points {
			live.Points[i] = f.points[(f.point+1+int64(i))%points]
		}
	}
	over := []*address{}
	for _, a := range l.addresses {
		if a.site != site {
			continue
		}
		if a.hour != now.Unix()/3600 || a.told == [3]bool{} {
			if now.Sub(a.seen) <= quietFor {
				live.Open++
			}
			continue
		}
		for i, count := range []*int{&live.Checked, &live.Refused, &live.Banned} {
			if a.told[i] {
				*count++
			}
		}
		over = append(over, a)
	}
	slices.SortFunc(over, func(a, b *address) int {
		return cmp.Or(b.seen.Compare(a.seen), cmp.Compare(a.client, b.client))
	})
	for _, a := range over[:min(len(over), rowsShown)] {
		row := a.done
		if a.report != nil {
			row = row.with(a.report)
		}
		live.Rows = append(live.Rows, *row)
	}
	return live
}

// with adds the numbers of one more report. There may be none yet.
func (row *LiveRow) with(r *report) *LiveRow {
	sum := LiveRow{}
	if row != nil {
		sum = *row
	}
	sum.IP, sum.Limit, sum.Peak, sum.Last = r.IP, r.Limit, max(sum.Peak, r.Peak), max(sum.Last, r.Last)
	sum.Times += r.Times
	sum.Requests += r.Requests
	sum.Checks += r.Checks
	sum.Solved += r.Solved
	sum.Refusals += r.Refusals
	sum.Bans += r.Bans
	sum.BannedAt = max(sum.BannedAt, r.BannedAt)
	if sum.Path == "" {
		sum.Method, sum.Path = r.Method, r.Path
	}
	sum.Paths, sum.Browsers = max(sum.Paths, len(r.paths)), max(sum.Browsers, len(r.agents))
	if sum.Agent == "" {
		if agents := most(r.agents); len(agents) > 0 {
			sum.Agent = agents[0].Name
		}
	}
	sum.AgentTimes += r.agents[sum.Agent]
	return &sum
}
