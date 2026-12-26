package filter

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/Deploykin/waf/internal/policy"
)

// livewirePages names the pages a Livewire request was made from. The form of a
// checked page is sent to one common address, so the address says nothing. Livewire
// signs the snapshot, and the page in it cannot be replaced.
//
// known is false for a request that looks like one but does not say where it is from.
func livewirePages(r *http.Request, path string, head []byte) (pages []string, known bool) {
	if r.Method != http.MethodPost {
		return nil, true
	}
	named := isLivewire(r, path)
	_, query, _ := strings.Cut(r.RequestURI, "?")
	inForm := hasComponents([]byte(query))

	// Laravel reads any other body as a form.
	if kind := r.Header.Get("Content-Type"); !strings.Contains(kind, "/json") && !strings.Contains(kind, "+json") {
		return nil, !named && !inForm && !hasComponents(head)
	}
	if !named && !inForm && !bytes.Contains(head, []byte("snapshot")) && !bytes.Contains(head, []byte(`\u`)) {
		return nil, true
	}
	pages, broken := readPages(head)
	if len(pages) == 0 {
		return nil, !broken && !named && !inForm
	}
	return pages, !broken
}

func isLivewire(r *http.Request, path string) bool {
	path = strings.ToLower(path)
	return r.Header.Get("X-Livewire") != "" ||
		strings.Contains(path, "livewire") && (strings.HasSuffix(strings.TrimRight(path, "/"), "/update") || strings.Contains(path, "/message/"))
}

// hasComponents finds components[0][snapshot] in a form or in the query.
func hasComponents(form []byte) bool {
	for _, text := range [][]byte{form, unescape(form)} {
		if bytes.Contains(text, []byte("components[")) && bytes.Contains(text, []byte("[snapshot]")) {
			return true
		}
	}
	return false
}

// unescape leaves a broken escape as it is, like PHP does.
func unescape(text []byte) []byte {
	out := make([]byte, 0, len(text))
	for i := 0; i < len(text); i++ {
		if text[i] == '%' && i+2 < len(text) {
			high, low := unhex(text[i+1]), unhex(text[i+2])
			if high >= 0 && low >= 0 {
				out = append(out, byte(high<<4|low))
				i += 2
				continue
			}
		}
		out = append(out, text[i])
	}
	return out
}

func unhex(c byte) int {
	if c >= 'A' && c <= 'F' {
		c |= 0x20
	}
	return strings.IndexByte("0123456789abcdef", c)
}

// readPages takes the keys as they are written: encoding/json would accept
// "Snapshot" for "snapshot", and PHP would not.
//
// broken reports components that could not be read to the end.
func readPages(body []byte) (pages []string, broken bool) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	if !opens(decoder, '{') {
		return nil, false
	}
	found := false
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return pages, found
		}
		switch key {
		case "components":
			found = true
			more, ok := readComponents(decoder)
			if pages = append(pages, more...); !ok {
				return pages, true
			}
		// Livewire 2.
		case "fingerprint":
			found = true
			var fingerprint map[string]json.RawMessage
			if decoder.Decode(&fingerprint) != nil {
				return pages, true
			}
			if page, ok := pageIn(fingerprint); ok {
				pages = append(pages, page)
			}
		default:
			var skipped json.RawMessage
			if decoder.Decode(&skipped) != nil {
				return pages, found
			}
		}
	}
	_, err := decoder.Token()
	return pages, found && err != nil
}

// readComponents also takes an object with numbers for keys: for PHP it is the same list.
func readComponents(decoder *json.Decoder) (pages []string, ok bool) {
	start, err := decoder.Token()
	if err != nil || (start != json.Delim('[') && start != json.Delim('{')) {
		return nil, false
	}
	for decoder.More() {
		if start == json.Delim('{') {
			if _, err := decoder.Token(); err != nil {
				return pages, false
			}
		}
		var component map[string]json.RawMessage
		var raw string
		var snapshot struct {
			Memo map[string]json.RawMessage `json:"memo"`
		}
		if decoder.Decode(&component) != nil || json.Unmarshal(component["snapshot"], &raw) != nil || json.Unmarshal([]byte(raw), &snapshot) != nil {
			return pages, false
		}
		page, ok := pageIn(snapshot.Memo)
		if !ok {
			return pages, false
		}
		pages = append(pages, page)
	}
	_, err = decoder.Token()
	return pages, err == nil
}

func opens(decoder *json.Decoder, with json.Delim) bool {
	token, err := decoder.Token()
	return err == nil && token == with
}

// pageIn reads the path the way Laravel gives it: without the first slash, and still encoded.
func pageIn(memo map[string]json.RawMessage) (string, bool) {
	var path string
	if json.Unmarshal(memo["path"], &path) != nil {
		return "", false
	}
	return policy.CleanPath("/" + strings.TrimPrefix(path, "/")), true
}
