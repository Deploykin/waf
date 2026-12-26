package engine

import (
	"net/http"
	"strings"

	"github.com/corazawaf/coraza/v3/types"
)

// Finding is the place in a request a rule is about.
type Finding struct {
	// Place is query, path, header, body or file.
	Place, Field string
	// Value is all that stands there, Hit the very piece the rule was looking for.
	Value, Hit string
}

const nameLimit = 200

// find copies what it takes: the transaction reuses its buffers once it is closed.
func find(r *http.Request, rule types.MatchedRule) Finding {
	for _, data := range rule.MatchedDatas() {
		if data.ChainLevel() != 0 {
			continue
		}
		found := Finding{
			Field: strings.Clone(cut(strings.TrimPrefix(data.Key(), "json."), nameLimit)),
			Value: strings.Clone(data.Value()),
			Hit:   strings.Clone(cut(data.Data(), nameLimit)),
		}
		found.Place = place(r, data.Variable().Name(), found)
		return found
	}
	return Finding{}
}

func place(r *http.Request, variable string, found Finding) string {
	switch {
	case strings.HasPrefix(variable, "REQUEST_HEADERS"):
		return "header"
	case strings.HasPrefix(variable, "FILES"):
		return "file"
	case strings.HasPrefix(variable, "ARGS_GET"):
		return "query"
	case variable == "ARGS" && r.URL != nil && r.URL.Query().Has(found.Field):
		return "query"
	case strings.HasPrefix(variable, "ARGS"):
		return "body"
	case variable == "REQUEST_URI_RAW":
		if path, _, ok := strings.Cut(r.RequestURI, "?"); ok && !strings.Contains(path, found.Hit) {
			return "query"
		}
	}
	return "path"
}

func cut(text string, limit int) string { return text[:min(len(text), limit)] }
