package filter

import (
	"encoding/json"
	"fmt"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Deploykin/waf/internal/policy"
)

// Ten minutes past an hour.
var noon = time.Unix(1_800_000_600, 0)

var usual = terms{policy.Block, 10, 1, 50, true, true}

type counter struct {
	*limits
	log *strings.Builder
}

func newCounter() counter {
	log := &strings.Builder{}
	return counter{newLimits(NewLog(log)), log}
}

func guest(client string) visit {
	return visit{site: "site-1", host: "shop.ru", client: client, method: "GET", path: "/catalog", agent: firefox, opens: true}
}

// flood sends so many requests a second and counts the answers.
func (c counter) flood(v visit, limit terms, from time.Time, perSecond int, lasts time.Duration) (steps [3]int) {
	for i := range int(lasts.Seconds() * float64(perSecond)) {
		verdict, _ := c.take(v, limit, from.Add(time.Duration(i)*time.Second/time.Duration(perSecond)))
		steps[verdict]++
	}
	return steps
}

func told[T any](t *testing.T, c counter, kind string) (list []T) {
	t.Helper()
	for line := range strings.Lines(c.log.String()) {
		if rest, ok := strings.CutPrefix(line, "@"+kind+" ["); ok {
			_, body, _ := strings.Cut(rest, "] ")
			var value T
			if err := json.Unmarshal([]byte(body), &value); err != nil {
				t.Fatalf("%v: %s", err, line)
			}
			list = append(list, value)
		}
	}
	return list
}

func (c counter) reports(t *testing.T) []report { return told[report](t, c, "limit") }
func (c counter) flowsOf(t *testing.T) []flow   { return told[flow](t, c, "flow") }

func TestOrdinaryVisitorIsNotNoticed(t *testing.T) {
	c := newCounter()
	if steps := c.flood(guest("192.0.2.1"), usual, noon, 10, time.Minute); steps[within] != 600 {
		t.Errorf("at the limit itself: %v", steps)
	}
	if steps := c.flood(guest("192.0.2.2"), usual, noon, 60, time.Second); steps[within] != 60 {
		t.Errorf("a burst within the reserve: %v", steps)
	}
	c.finish(noon.Add(time.Minute))
	if reports := c.reports(t); len(reports) != 0 {
		t.Errorf("reported: %+v", reports)
	}
}

func TestLadder(t *testing.T) {
	c := newCounter()
	steps := c.flood(guest("192.0.2.1"), usual, noon, 50, 10*time.Second)

	// The reserve and ten a second go through, then ten checks nobody passes, then refusals.
	if steps[within] < 155 || steps[within] > 162 || steps[toCheck] != checksBeforeRefusal || steps[toRefuse] != 500-steps[within]-steps[toCheck] {
		t.Fatalf("%v", steps)
	}
	bans := strings.Count(c.log.String(), "192.0.2.1 [2027-01-15T08:10:")
	if bans != 1 || !strings.Contains(c.log.String(), ` action=ban ban=1 site=site-1 host=shop.ru rule=rate hit=0 status=429 "GET /catalog"`+"\n") {
		t.Errorf("%d bans: %s", bans, c.log)
	}

	c.finish(noon.Add(10 * time.Second))
	reports := c.reports(t)
	if len(reports) != 1 {
		t.Fatalf("%d reports", len(reports))
	}
	r := reports[0]
	if r.IP != "192.0.2.1" || r.Site != "site-1" || r.Host != "shop.ru" || r.Mode != policy.Block || r.Limit != [3]int64{10, 1, 50} {
		t.Errorf("%+v", r)
	}
	if r.Peak != 50 || r.Times != int64(steps[toCheck]+steps[toRefuse]) || r.Checks != int64(steps[toCheck]) || r.Refusals != int64(steps[toRefuse]) || r.Bans != int64(bans) || r.Solved != 0 {
		t.Errorf("%+v", r)
	}
	if r.First != noon.Unix()+1 || r.CheckedAt != r.First || r.RefusedAt < r.CheckedAt || r.BannedAt <= r.RefusedAt || r.Ended != "refused" || r.Last != noon.Unix()+9 || r.SolvedAt != 0 {
		t.Errorf("%+v", r)
	}
}

func TestStepsAreChosen(t *testing.T) {
	for name, one := range map[string]struct {
		change func(*visit, *terms)
		checks bool
	}{
		"the check is off":     {func(_ *visit, l *terms) { l.check = false }, false},
		"a background request": {func(v *visit, _ *terms) { v.opens = false }, false},
		"has passed already":   {func(v *visit, _ *terms) { v.holder = "abc" }, false},
		"opens a page":         {func(*visit, *terms) {}, true},
	} {
		c, v, limit := newCounter(), guest("192.0.2.1"), usual
		one.change(&v, &limit)
		if steps := c.flood(v, limit, noon, 100, 3*time.Second); (steps[toCheck] > 0) != one.checks || steps[toRefuse] == 0 {
			t.Errorf("%s: %v", name, steps)
		}
	}
	c, limit := newCounter(), usual
	limit.ban = false
	if c.flood(guest("192.0.2.1"), limit, noon, 100, 5*time.Second); strings.Contains(c.log.String(), "action=ban") {
		t.Error("banned without being asked to")
	}
}

func TestWhoHasPassedIsCountedApart(t *testing.T) {
	c := newCounter()
	c.flood(guest("192.0.2.1"), usual, noon, 100, 5*time.Second)
	if steps := c.flood(guest("192.0.2.1"), usual, noon.Add(5*time.Second), 1000, 20*time.Millisecond); steps[toRefuse] < 18 {
		t.Fatalf("the address is over the limit, and still %v", steps)
	}
	person := guest("192.0.2.1")
	person.holder = "person"
	if steps := c.flood(person, usual, noon.Add(5*time.Second), 5, 10*time.Second); steps[within] != 50 {
		t.Errorf("a person suffers for the neighbour: %v", steps)
	}
	person.holder = "impatient"
	if steps := c.flood(person, usual, noon.Add(5*time.Second), 50, 10*time.Second); steps[toRefuse] < 300 || steps[toCheck] != 0 {
		t.Errorf("a pass is not a way around the limit: %v", steps)
	}
}

func TestManyPassesDoNotLiftTheLimit(t *testing.T) {
	c := newCounter()
	through := 0
	for i := range 5000 {
		v := guest("192.0.2.1")
		v.holder = fmt.Sprint(i)
		if verdict, _ := c.take(v, usual, noon.Add(time.Duration(i)*time.Millisecond)); verdict == within {
			through++
		}
	}
	if most := crowdFactor * (60 + 5*10); through > most+1 {
		t.Errorf("%d came through with a pass each, at most %d expected", through, most)
	}
}

func TestSolvingStartsTheChecksAnew(t *testing.T) {
	c := newCounter()
	c.flood(guest("192.0.2.1"), usual, noon, 100, time.Second)
	c.solved("site-1", "192.0.2.1", noon.Add(time.Second))
	if verdict, _ := c.take(guest("192.0.2.1"), usual, noon.Add(time.Second)); verdict == toRefuse {
		t.Error("others behind the address must see the check")
	}
	c.solved("site-1", "192.0.2.9", noon)
	c.solved("site-2", "192.0.2.1", noon)
	c.finish(noon.Add(2 * time.Second))
	if r := c.reports(t); len(r) != 1 || r[0].Solved != 1 || r[0].SolvedAt != noon.Unix()+1 || r[0].Ended != "solved" {
		t.Errorf("%+v", r)
	}
}

func TestSolvingAfterTheReportIsToldToo(t *testing.T) {
	c := newCounter()
	c.flood(guest("192.0.2.1"), terms{policy.Block, 1, 1, 0, true, false}, noon, 3, time.Second)
	c.sweep(noon.Add(2 * time.Minute))
	c.solved("site-1", "192.0.2.1", noon.Add(3*time.Minute))
	c.finish(noon.Add(4 * time.Minute))
	reports := c.reports(t)
	if len(reports) != 2 || reports[1].Solved != 1 || reports[1].Times != 0 || reports[1].Path != "" || reports[1].Ended != "solved" {
		t.Errorf("%+v", reports)
	}
}

func TestWatchingStopsNobodyAndGuesses(t *testing.T) {
	limit := usual
	limit.mode = policy.Watch

	c := newCounter()
	c.flood(guest("192.0.2.1"), limit, noon, 100, 10*time.Second)
	if strings.Contains(c.log.String(), "action=ban") {
		t.Error("only watching, and still banned")
	}
	c.finish(noon.Add(time.Minute))
	if r := c.reports(t); len(r) != 1 || r[0].Mode != policy.Watch || r[0].Checks != 1 || r[0].Refusals < 500 || r[0].Bans == 0 {
		t.Errorf("a bot: %+v", r)
	}

	// Twenty people behind one address, each at an ordinary pace: all of them would pass.
	c = newCounter()
	for i := range 20 * 60 {
		v := guest("198.51.100.40")
		v.agent = fmt.Sprintf("browser %d", i%20)
		c.take(v, limit, noon.Add(time.Duration(i)*50*time.Millisecond))
	}
	c.finish(noon.Add(time.Hour))
	if r := c.reports(t); len(r) != 1 || r[0].Checks == 0 || r[0].Checks > 20 || r[0].Refusals != 0 || r[0].Browsers != 20 || len(r[0].Agents) != namedInAReport {
		t.Errorf("an office: %+v", r)
	}
}

func TestLimitByTheMinuteAndByTheHour(t *testing.T) {
	c := newCounter()
	slow := terms{policy.Block, 5, 60, 0, false, false}
	if steps := c.flood(guest("192.0.2.1"), slow, noon, 1, 5*time.Second); steps[within] != 5 {
		t.Errorf("five a minute may come one after another: %v", steps)
	}
	verdict, wait := c.take(guest("192.0.2.1"), slow, noon.Add(5*time.Second))
	if verdict != toRefuse || wait < 5*time.Second || wait > 20*time.Second {
		t.Errorf("%v, wait %v", verdict, wait)
	}
	if verdict, _ := c.take(guest("192.0.2.1"), slow, noon.Add(5*time.Second+wait)); verdict != within {
		t.Error("has waited for as long as was asked, and is refused again")
	}
	c.finish(noon.Add(time.Minute))
	if r := c.reports(t); r[0].Peak != 7 {
		t.Errorf("the peak is counted by the minute: %d", r[0].Peak)
	}

	hourly := terms{policy.Block, 100, 3600, 0, false, false}
	c.flood(guest("192.0.2.2"), hourly, noon, 100, 2*time.Second)
	if _, wait := c.take(guest("192.0.2.2"), hourly, noon.Add(2*time.Second)); wait < 10*time.Minute || wait > time.Hour {
		t.Errorf("wait %v", wait)
	}
}

func TestLadderStartsAnewAfterAWhile(t *testing.T) {
	c := newCounter()
	c.flood(guest("192.0.2.1"), usual, noon, 100, 5*time.Second)
	later := noon.Add(ladderLasts + 10*time.Second)
	if steps := c.flood(guest("192.0.2.1"), usual, later, 100, time.Second); steps[toCheck] != checksBeforeRefusal {
		t.Errorf("%v", steps)
	}
}

func TestReportsFollowTheHour(t *testing.T) {
	c := newCounter()
	c.flood(guest("192.0.2.1"), usual, noon.Add(50*time.Minute-3*time.Second), 100, 6*time.Second)
	c.finish(noon.Add(50 * time.Minute))
	reports := c.reports(t)
	if len(reports) != 2 || reports[0].Last/3600 == reports[1].First/3600 || reports[0].First/3600 != reports[0].Last/3600 {
		t.Fatalf("%+v", reports)
	}
	checked, refused := int64(0), int64(0)
	for _, f := range c.flowsOf(t) {
		checked, refused = checked+f.Checked, refused+f.Refused
	}
	if checked != 1 || refused != 2 {
		t.Errorf("the address is told about once an hour: %d, %d", checked, refused)
	}
}

func TestReportsAreWrittenInTime(t *testing.T) {
	c := newCounter()
	c.flood(guest("192.0.2.1"), usual, noon, 100, 2*time.Second)
	c.sweep(noon.Add(30 * time.Second))
	if len(c.reports(t)) != 0 {
		t.Error("too early")
	}
	c.sweep(noon.Add(2 * time.Minute))
	if len(c.reports(t)) != 1 {
		t.Error("has been quiet for a minute")
	}
	c.sweep(noon.Add(3 * time.Minute))
	if len(c.reports(t)) != 1 {
		t.Error("told twice")
	}

	c = newCounter()
	for minute := range 12 {
		c.flood(guest("192.0.2.1"), usual, noon.Add(time.Duration(minute)*time.Minute), 100, time.Minute)
		c.sweep(noon.Add(time.Duration(minute+1) * time.Minute))
	}
	reports := c.reports(t)
	if len(reports) != 2 {
		t.Fatalf("%d reports about a flood of 12 minutes", len(reports))
	}
	c.finish(noon.Add(12 * time.Minute))
	times, stopped := int64(0), int64(0)
	for _, r := range c.reports(t) {
		times += r.Times
	}
	for _, f := range c.flowsOf(t) {
		stopped += f.Stopped
	}
	if times != stopped || times < 60000 {
		t.Errorf("%d told by the address, %d by the site", times, stopped)
	}
}

func TestPagesAndBrowsersAreNamed(t *testing.T) {
	c := newCounter()
	for i := range 2000 {
		v := guest("192.0.2.1")
		switch {
		case i%10 < 6:
			v.path = "/search"
		case i%10 < 9:
			v.method, v.path = "POST", "/login"
		default:
			v.path = fmt.Sprintf("/item/%d", i)
		}
		v.agent = []string{firefox, "curl/8"}[i%2]
		c.take(v, usual, noon)
	}
	c.finish(noon)
	r := c.reports(t)[0]
	if r.Method != "GET" || r.Path != "/search" || r.Paths != pathsEachAtMost || len(r.Pages) != namedInAReport || r.Pages[1].Name != "POST /login" || r.Pages[0].Times <= r.Pages[1].Times {
		t.Errorf("%+v", r)
	}
	if r.Browsers != 2 || len(r.Agents) != 2 {
		t.Errorf("%+v", r.Agents)
	}
}

func TestSitesAndAddressesDoNotMix(t *testing.T) {
	c := newCounter()
	c.flood(guest("192.0.2.1"), usual, noon, 100, 5*time.Second)
	another := guest("192.0.2.1")
	another.site = "site-2"
	for _, v := range []visit{guest("192.0.2.2"), another} {
		if verdict, _ := c.take(v, usual, noon.Add(5*time.Second)); verdict != within {
			t.Errorf("%s at %s: %v", v.client, v.site, verdict)
		}
	}
	// A provider gives out IPv6 by whole networks.
	c.flood(guest("2001:db8:1:2::1"), usual, noon, 100, 5*time.Second)
	for client, want := range map[string]step{"2001:db8:1:2:ffff::9": toRefuse, "2001:db8:1:3::1": within, "::ffff:192.0.2.77": within, "nonsense": within} {
		if steps := c.flood(guest(client), usual, noon.Add(5*time.Second), 1000, 20*time.Millisecond); steps[want] < 18 {
			t.Errorf("%s: %v", client, steps)
		}
	}
}

func TestAnotherLimitStartsFromAFullReserve(t *testing.T) {
	c := newCounter()
	c.flood(guest("192.0.2.1"), usual, noon, 100, 5*time.Second)
	soft := terms{policy.Block, 30, 1, 100, true, false}
	if verdict, _ := c.take(guest("192.0.2.1"), soft, noon.Add(5*time.Second)); verdict != within {
		t.Error("the new limit is higher, and the old refusal still stands")
	}
	if r := c.reports(t); len(r) != 1 || r[0].Limit != [3]int64{10, 1, 50} {
		t.Errorf("what was under the old limit is told apart: %+v", r)
	}
}

func TestFlowOfASite(t *testing.T) {
	c := newCounter()
	c.flood(guest("192.0.2.1"), usual, noon, 200, 2*time.Second)
	for range 7 {
		c.saw("site-1", policy.Block, false, noon.Add(time.Minute))
		c.saw("site-1", policy.Block, true, noon.Add(time.Minute))
	}
	c.sweep(noon.Add(4 * time.Minute))
	if len(c.flowsOf(t)) != 0 {
		t.Error("too early")
	}
	c.sweep(noon.Add(5 * time.Minute))
	c.sweep(noon.Add(10 * time.Minute))
	flows := c.flowsOf(t)
	if len(flows) != 1 {
		t.Fatalf("%d lines, one is expected: nothing came later", len(flows))
	}
	f := flows[0]
	if f.At != noon.Unix() || f.Requests != 414 || f.Shared != 7 || f.Came != 200 || f.Over != 190 || f.Stopped < 300 || f.Checked != 1 || f.Refused != 1 || f.Banned != 1 {
		t.Errorf("%+v", f)
	}
}

func TestFlowOfAnotherModeIsToldApart(t *testing.T) {
	c := newCounter()
	watching := usual
	watching.mode = policy.Watch
	c.flood(guest("192.0.2.1"), watching, noon, 100, 2*time.Second)
	c.flood(guest("192.0.2.1"), usual, noon.Add(2*time.Second), 100, 2*time.Second)
	c.finish(noon.Add(4 * time.Second))
	flows, reports := c.flowsOf(t), c.reports(t)
	if len(flows) != 2 || flows[0].Mode != policy.Watch || flows[1].Mode != policy.Block || flows[0].Requests != 200 || flows[1].Requests != 200 {
		t.Errorf("%+v", flows)
	}
	if len(reports) != 2 || reports[0].Mode != policy.Watch || reports[1].Mode != policy.Block {
		t.Errorf("%+v", reports)
	}
}

func TestLiveRowTellsHowOftenItsBrowserCame(t *testing.T) {
	c := newCounter()
	c.flood(guest("192.0.2.1"), usual, noon, 100, time.Second)
	for i := range 100 {
		v := guest("192.0.2.2")
		v.agent = fmt.Sprintf("Browser %d", i)
		c.take(v, usual, noon)
	}
	for _, row := range c.live("site-1", noon.Add(time.Second)).Rows {
		if want := map[string]int64{"192.0.2.1": row.Requests, "192.0.2.2": 1}[row.IP]; row.Requests < row.Times || row.Times < 30 || row.AgentTimes != want {
			t.Errorf("%s: %d of %d", row.IP, row.AgentTimes, row.Requests)
		}
	}
	c.finish(noon.Add(time.Second))
	for _, r := range c.reports(t) {
		if r.Requests < r.Times || r.IP == "192.0.2.1" && r.Agents[0].Times != r.Requests {
			t.Errorf("%+v", r)
		}
	}
}

func TestLive(t *testing.T) {
	c := newCounter()
	if live := c.live("site-1", noon); live.Open != 0 || len(live.Rows) != 0 {
		t.Errorf("%+v", live)
	}
	c.flood(guest("192.0.2.1"), usual, noon, 100, 10*time.Second)
	for i := range rowsShown + 3 {
		c.flood(guest(fmt.Sprintf("203.0.113.%d", i+1)), usual, noon.Add(20*time.Second), 100, time.Second)
	}
	c.take(guest("192.0.2.200"), usual, noon.Add(20*time.Second))
	elsewhere := guest("192.0.2.201")
	elsewhere.site = "site-2"
	c.take(elsewhere, usual, noon.Add(20*time.Second))
	now := noon.Add(21 * time.Second)

	live := c.live("site-1", now)
	if live.At != now.Unix() || live.Step != 5 || live.Open != 1 || live.Checked != rowsShown+4 || live.Refused != rowsShown+4 || live.Banned != 1 || len(live.Rows) != rowsShown {
		t.Errorf("%+v", live)
	}
	if slices.ContainsFunc(live.Rows, func(r LiveRow) bool { return r.IP == "192.0.2.1" }) {
		t.Error("the latest go first")
	}
	last := live.Points[points-1]
	busy := live.Points[points-5]
	if last != [2]int64{1300 + 1, 1300 - 13*60 - 13*9} && last[0] != 1301 {
		t.Errorf("the last point: %v", last)
	}
	if busy[0] != 500 || busy[1] < 380 || live.Points[0] != [2]int64{} {
		t.Errorf("points: %v", live.Points[points-6:])
	}

	if row := live.Rows[0]; row.Bans > 0 != (row.BannedAt > 0) {
		t.Errorf("%+v", row)
	}

	// The report is written down, and the row goes on from where it was.
	before := c.live("site-1", now).Rows[0]
	c.sweep(now.Add(2 * time.Minute))
	if after := c.live("site-1", now.Add(2*time.Minute)).Rows; len(after) != rowsShown || after[0] != before {
		t.Errorf("%+v is now %+v", before, after)
	}
	if live := c.live("site-1", now.Add(11*time.Minute)); live.Points != ([points][2]int64{}) {
		t.Errorf("ten quiet minutes: %v", live.Points)
	}
}

func TestBanIsAskedForAgainOnlyWhenItHasNotWorked(t *testing.T) {
	c := newCounter()
	c.flood(guest("192.0.2.1"), usual, noon, 500, 50*time.Second)
	if bans := strings.Count(c.log.String(), "action=ban"); bans != 1 {
		t.Errorf("%d bans while Fail2Ban is at it", bans)
	}
	c.flood(guest("192.0.2.1"), usual, noon.Add(50*time.Second), 500, 20*time.Second)
	if bans := strings.Count(c.log.String(), "action=ban"); bans != 2 {
		t.Errorf("%d bans after a minute of refusals", bans)
	}
}

func TestBansDoNotComeAllAtOnce(t *testing.T) {
	c := newCounter()
	for i := range 40 {
		c.flood(guest(fmt.Sprintf("203.0.113.%d", i+1)), usual, noon, 1000, time.Second)
	}
	if bans := strings.Count(c.log.String(), "action=ban"); bans != bansPerSecond {
		t.Errorf("%d bans in a second", bans)
	}
	for i := range 40 {
		c.flood(guest(fmt.Sprintf("203.0.113.%d", i+1)), usual, noon.Add(time.Duration(1+i/5)*time.Second), 100, time.Second)
	}
	if bans := strings.Count(c.log.String(), "action=ban"); bans < 30 {
		t.Errorf("only %d of the rest are banned later", bans-bansPerSecond)
	}
}

func TestFloodFromEverywhereStaysInMemoryLimits(t *testing.T) {
	c := newCounter()
	before := heap()
	limit := terms{policy.Block, 1, 1, 0, true, true}
	for i := range addressesAtMost + 100 {
		v := guest(fmt.Sprintf("10.%d.%d.%d", i>>16, i>>8&255, i&255))
		v.path, v.holder = "/"+strings.Repeat("x", 300), ""
		for range 3 {
			c.take(v, limit, noon)
		}
	}
	if len(c.addresses) != addressesAtMost || c.detailed != detailedAtMost {
		t.Errorf("%d addresses, %d in detail", len(c.addresses), c.detailed)
	}
	if verdict, _ := c.take(guest("192.0.2.1"), limit, noon); verdict != within {
		t.Error("who is not counted must get to the site")
	}
	if grown := (heap() - before) >> 20; grown > 60 {
		t.Errorf("%d MB", grown)
	}

	c.sweep(noon.Add(2 * time.Minute))
	if n := len(c.reports(t)); n != reportsPerSweep {
		t.Errorf("%d reports at once", n)
	}
	for i := range addressesAtMost / reportsPerSweep {
		c.sweep(noon.Add(2*time.Hour + time.Duration(i)*time.Second))
	}
	if len(c.addresses)+len(c.holders)+len(c.flows)+c.detailed != 0 {
		t.Errorf("left: %d addresses, %d holders, %d flows, %d in detail", len(c.addresses), len(c.holders), len(c.flows), c.detailed)
	}
}

func TestManyBrowsersEverywhereStayInMemoryLimits(t *testing.T) {
	c := newCounter()
	before := heap()
	limit := terms{policy.Watch, 1, 1, 0, true, true}
	for i := range 20000 {
		v := guest(fmt.Sprintf("10.%d.%d.%d", i>>16, i>>8&255, i&255))
		for browser := range 30 {
			v.agent = "Browser " + strconv.Itoa(browser)
			c.take(v, limit, noon)
		}
	}
	if c.guests != guestsInAll {
		t.Errorf("%d browsers remembered", c.guests)
	}
	if grown := (heap() - before) >> 20; grown > 60 {
		t.Errorf("%d MB", grown)
	}
	for i := range 20000 / reportsPerSweep {
		c.sweep(noon.Add(2*time.Hour + time.Duration(i)*time.Second))
	}
	if len(c.addresses)+c.guests != 0 {
		t.Errorf("left: %d addresses, %d browsers", len(c.addresses), c.guests)
	}
}

func TestLiveSurvivesClockSetBack(t *testing.T) {
	c := newCounter()
	c.flood(guest("192.0.2.1"), usual, noon, 100, 20*time.Second)
	earlier := noon.Add(-10 * time.Minute)
	c.flood(guest("192.0.2.1"), usual, earlier, 100, 20*time.Second)
	live := c.live("site-1", earlier.Add(20*time.Second))
	if last := live.Points[points-4 : points-1]; last[0][0] != 500 || last[1][0] != 500 || last[2][0] != 500 {
		t.Errorf("%v", last)
	}

	// A request that has waited for its turn over the border of two points wipes nothing.
	c.take(guest("192.0.2.1"), usual, earlier.Add(15*time.Second))
	if after := c.live("site-1", earlier.Add(20*time.Second)); after.Points[points-3][0] != 500 {
		t.Errorf("%v", after.Points[points-5:])
	}
}

func heap() int64 {
	runtime.GC()
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return int64(stats.HeapAlloc)
}

func BenchmarkTake(b *testing.B) {
	c, v := newCounter(), guest("192.0.2.1")
	for i := range b.N {
		c.take(v, usual, noon.Add(time.Duration(i)*time.Millisecond))
	}
}
