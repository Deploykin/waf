package filter

import (
	_ "embed"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Deploykin/waf/internal/policy"
)

//go:embed wait.html
var waitHTML string

// stops counts a request against the limit of the site, and answers it when it is one too many.
func (f *Filter) stops(w http.ResponseWriter, q request, now *state, site policy.Site) bool {
	at := time.Now()
	limit := &site.Limit
	if now.policy.IsShared(q.client) {
		f.limits.saw(q.site, limit.Mode, true, at)
		return false
	}
	if limit.Allows(q.client) || q.isOwn(now.policy) || validProbe(now.policy.Key, q.site, q.Header.Get(probeHeader), at) || f.bots.identify(q.UserAgent(), q.client) == genuine {
		f.limits.saw(q.site, limit.Mode, false, at)
		return false
	}

	v := visit{site: q.site, host: q.host, client: q.client, method: q.Method, path: q.path, agent: q.UserAgent(), opens: q.isRead() && q.opensPage() && !q.looksAhead()}
	if pass := q.cookie(cookiePass); pass != "" && f.passes.valid(now.policy.Key, q.who(now.policy), pass, 0, at) {
		_, rest, _ := strings.Cut(pass, ".")
		v.holder, _, _ = strings.Cut(rest, ".")
	}
	verdict, wait := f.limits.take(v, terms{limit.Mode, limit.Rate, limit.Per, limit.Burst, limit.Check, limit.Ban}, at)
	if verdict == within || limit.Mode == policy.Watch {
		return false
	}

	f.instead(w, q)
	if verdict == toCheck {
		f.asked.Add(1)
		f.page(w, q, now, site.Check.Button || f.visitors.isDoubtful(q.client, at), at)
		return true
	}

	f.limited.Add(1)
	if v.holder != "" {
		// Has passed the check and still asks too often: next time it has to press the button.
		f.visitors.doubt(q.client, at)
	}
	seconds := strconv.Itoa(int(wait.Seconds()))
	w.Header().Set("Retry-After", seconds)
	if !q.opensPage() {
		http.Error(w, "Too many requests. Try again in "+seconds+" seconds.", http.StatusTooManyRequests)
		return true
	}
	q.show(w, http.StatusTooManyRequests, waitHTML, "Too many requests", "Слишком много запросов", "{{left}}", seconds)
	return true
}
