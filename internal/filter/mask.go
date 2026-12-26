package filter

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// What stands in the journal for a value that must not get there.
const hidden = "•••"

var (
	secretParts = []string{"pass", "pwd", "secret", "token", "auth", "apikey", "accesskey", "privatekey", "credential", "session", "csrf", "xsrf", "card", "cvv", "cvc", "signature", "otp", "2fa", "mfa", "smscode", "verificationcode", "confirmationcode"}
	secretNames = []string{"pin", "sid", "pan", "key", "code"}
)

// isSecret goes by the name of a field or a header, however it is spelled.
func isSecret(name string) bool {
	name = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r >= 'а' && r <= 'я' {
			return r
		}
		return -1
	}, strings.ToLower(decode(name)))
	if slices.Contains(secretNames, name) || strings.Contains(name, "парол") {
		return true
	}
	// "authorization" is a secret, "author" is not.
	name = strings.ReplaceAll(strings.ReplaceAll(name, "authoriz", "auth"), "author", "")
	return slices.ContainsFunc(secretParts, func(part string) bool { return strings.Contains(name, part) })
}

var (
	pairs   = regexp.MustCompile(`([^&=?;\s"'<>{},]{1,128})=([^&\s"'<>]+)`)
	quoted  = regexp.MustCompile(`([\w.\-\[\]]{1,128})\s*[:=]\s*\\*["']`)
	ending  = regexp.MustCompile(`["'](?:[\s,)}\]&>/;?\\]|$)`)
	escapes = regexp.MustCompile(`%[0-9A-Fa-f]{2}|\+`)
	cards   = regexp.MustCompile(`\b[2-6]\d{3}(?:(?:[ +\-]|%20)?\d{3,6}){2,4}\b`)
	tags    = regexp.MustCompile(`<([A-Za-z_][\w:.\-]{0,64})([^<>]*)>([^<]+)`)
)

// mask hides the values of secret fields in a text of any kind: a query, a
// form, JSON, JSON inside JSON, XML. The kind it claims to be is not trusted.
func mask(text string) string {
	text = maskCards(maskQuoted(maskJSON(maskPairs(text, 3))))
	return tags.ReplaceAllStringFunc(text, func(tag string) string {
		m := tags.FindStringSubmatch(tag)
		if !isSecret(m[1]) || strings.TrimSpace(m[3]) == "" {
			return tag
		}
		return "<" + m[1] + m[2] + ">" + hidden
	})
}

// maskCards finds the number of a card by its check digit, whatever field it is in.
func maskCards(text string) string {
	return cards.ReplaceAllStringFunc(text, func(number string) string {
		digits, sum := 0, 0
		plain := strings.ReplaceAll(number, "%20", "")
		for i := len(plain) - 1; i >= 0; i-- {
			d := int(plain[i] - '0')
			if d < 0 || d > 9 {
				continue
			}
			if digits++; digits%2 == 0 {
				if d *= 2; d > 9 {
					d -= 9
				}
			}
			sum += d
		}
		if digits < 15 || digits > 19 || sum%10 != 0 {
			return number
		}
		return hidden
	})
}

// maskPairs follows an address inside an address, encoded or not, a few levels down.
func maskPairs(text string, depth int) string {
	return pairs.ReplaceAllStringFunc(text, func(pair string) string {
		name, value, _ := strings.Cut(pair, "=")
		if isSecret(name) {
			return name + "=" + hidden
		}
		if depth == 0 {
			return pair
		}
		if strings.Contains(value, "=") {
			value = maskPairs(value, depth-1)
		}
		return name + "=" + maskEncoded(value, depth)
	})
}

func maskEncoded(value string, depth int) string {
	plain := decode(value)
	if plain == value || depth == 0 {
		return value
	}
	clean := maskEncoded(maskQuoted(maskJSON(maskPairs(plain, depth-1))), depth-1)
	if clean == plain {
		return value
	}
	return strings.ReplaceAll(url.QueryEscape(clean), url.QueryEscape(hidden), hidden)
}

// decode leaves alone what is not escaped properly: the text may be cut in the middle.
func decode(text string) string {
	return escapes.ReplaceAllStringFunc(text, func(escape string) string {
		plain, _ := url.QueryUnescape(escape)
		return plain
	})
}

// maskQuoted is for name: "value" and name="value".
func maskQuoted(text string) string {
	var out strings.Builder
	for {
		at := quoted.FindStringSubmatchIndex(text)
		if at == nil {
			out.WriteString(text)
			return out.String()
		}
		out.WriteString(text[:at[1]])
		name := text[at[2]:at[3]]
		text = text[at[1]:]
		if !isSecret(name) || strings.HasPrefix(text, hidden) {
			continue
		}
		out.WriteString(hidden)
		if end := ending.FindStringIndex(text); end != nil {
			text = text[end[0]:]
		} else {
			text = ""
		}
	}
}

// maskJSON takes every quote for the beginning of a name. JSON inside JSON has
// its quotes escaped, so a string ends with a quote escaped just as deep.
func maskJSON(text string) string {
	var out strings.Builder
	written := 0
	for i := 0; i < len(text); i++ {
		if text[i] != '"' {
			continue
		}
		depth := slashes(text, i)
		end := closing(text, i+1, depth)
		if end < 0 || !isSecret(text[i+1:end-depth]) {
			continue
		}
		from := skip(text, end+1, " \t\r\n")
		if from == len(text) || text[from] != ':' {
			continue
		}
		from = skip(text, from+1, " \t\r\n")
		if to := valueEnd(text, from, depth); to > from {
			quote := strings.Repeat(`\`, depth) + `"`
			out.WriteString(text[written:from] + quote + hidden + quote)
			written, i = to, to-1
		}
	}
	out.WriteString(text[written:])
	return out.String()
}

func slashes(text string, quote int) (count int) {
	for quote-count > 0 && text[quote-count-1] == '\\' {
		count++
	}
	return count
}

// closing finds the quote that ends a string opened with depth backslashes.
func closing(text string, from, depth int) int {
	for i := from; i < len(text); i++ {
		if text[i] == '"' && slashes(text[from:], i-from)%(2*(depth+1)) == depth {
			return i
		}
	}
	return -1
}

func skip(text string, from int, set string) int {
	for from < len(text) && strings.IndexByte(set, text[from]) >= 0 {
		from++
	}
	return from
}

// valueEnd is where the value ends, or the end of the text when that is not certain.
func valueEnd(text string, from, depth int) int {
	open := skip(text, from, `\`)
	if open < len(text) && text[open] == '"' {
		if end := closing(text, open+1, depth); end >= 0 {
			return end + 1
		}
		return len(text)
	}
	if from >= len(text) {
		return from
	}
	if text[from] != '{' && text[from] != '[' {
		if end := strings.IndexAny(text[from:], ",}]\r\n"); end >= 0 {
			return from + end
		}
		return len(text)
	}
	for i, level := from, 0; i < len(text); i++ {
		switch text[i] {
		case '"':
			end := closing(text, i+1, slashes(text, i))
			if end < 0 {
				return len(text)
			}
			i = end
		case '{', '[':
			level++
		case '}', ']':
			if level--; level == 0 {
				return i + 1
			}
		}
	}
	return len(text)
}
