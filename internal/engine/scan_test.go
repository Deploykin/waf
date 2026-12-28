package engine

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

const (
	jsonType  = "application/json"
	formType  = "application/x-www-form-urlencoded"
	partsType = "multipart/form-data; boundary=B"
	tuple     = `"components":[{"updates":{"a":[["x"],{"s":"clctn","class":"X"}]}}]`
)

func part(name, value string) string {
	return fmt.Sprintf("--B\r\nContent-Disposition: form-data; name=\"%s\"\r\n\r\n%s\r\n", name, value)
}

func scanned(t *testing.T, kind, uri, body string) string {
	t.Helper()
	// In pieces of an awkward size: nothing may depend on where a chunk ends.
	r := build(t, request{Method: "POST", URI: uri, Headers: map[string]string{"Content-Type": kind}, Body: body})
	s := newScan(r)
	for rest := []byte(body); len(rest) > 0; {
		size := min(7, len(rest))
		_, _ = s.Write(rest[:size])
		rest = rest[size:]
	}
	pieces := strings.Join(s.end(), ",")
	whole := codes(Exploits(r, nil))
	if !strings.Contains(uri, "?") && pieces != whole {
		t.Errorf("%.80q: %q in pieces, %q at once", body, pieces, whole)
	}
	return whole
}

func TestScanReadsABodyTheWayPhpDoes(t *testing.T) {
	filler := strings.Repeat("1,", 30_000)

	for title, q := range map[string][2]string{
		"many arguments":              {jsonType, `{"p":[` + filler + `1],` + tuple + `}`},
		"type of another parser":      {"multipart/json", `{"p":[` + filler + `1],` + tuple + `}`},
		"parameter of another parser": {"application/json; x=multipart", `{` + tuple + `}`},
		"form that mentions parts":    {formType + "; x=multipart", "components[0][updates][a][1][s]=clctn"},
		"keys before the type":        {jsonType, `{"components":[{"updates":{"a":["x",{"class":"X","z":{"k":[1,2]},"s":"clctn"}]}}]}`},
		"object for an array":         {jsonType, `{"components":[{"updates":{"a":{"1":{"s":"clctn"},"0":"x"}}}]}`},
		"escaped keys":                {jsonType, `{"components":[{"\u0075pdates":{"a":["x",{"\u0073":"cl\u0063tn"}]}}]}`},
		"spaces Laravel trims":        {jsonType, `{"components":[{"updates":{"a":["x",{"s":" \u200b\t clctn` + strings.Repeat(" ", 50) + `"}]}}]}`},
		"spaces in a form":            {formType, "components[0][updates][a][1][s]=+%0Aclctn%20"},
		"numbered by PHP":             {formType, "components[0][updates][a][]=x&components[0][updates][a][][s]=clctn"},
		"tail PHP drops":              {formType, "components[0][updates][a][1][s]tail=clctn"},
		"long key":                    {formType, "components[0][updates][a." + strings.Repeat("k", 5000) + "][1][s]=clctn"},
		"percent signs around":        {formType, "p=100%&q=%%4&components%5B0%5D%5Bupdates%5D%5Ba%5D%5B1%5D%5B%73%5D=%63lctn"},
		"broken name of a part":       {partsType, part("components[0][upd\r\nates][a\r\n][1][s]", "clctn") + "--B--\r\n"},
		"boundary inside a name":      {partsType, part("components[0][updates][a\r\n--x][1][s]", "clctn") + "--B--\r\n"},
		"zero inside a name":          {partsType, part("components[0][upd\x00zz\r\nates][a][1][s]", "clctn") + "--B--\r\n"},
		"headers ended by a zero":     {partsType, strings.Replace(part("components[0][updates][a][1][s]", "clctn"), "\r\n\r\n", "\r\n\x00zz\r\n", 1) + "--B--\r\n"},
		"header after the name":       {partsType, strings.Replace(part("components[0][updates][a][1][s]", "clctn"), "\r\n\r\n", "\r\nX-A: ["+strings.Repeat("z", 9000)+"]\r\n\r\n", 1) + "--B--\r\n"},
		"empty lines in the value":    {partsType, part("components[0][updates][a][1][s]", "\r\nclctn\r\n") + "--B--\r\n"},
		"no closing boundary":         {partsType, part("components[0][updates][a][1][s]", "clctn")},
	} {
		if got := scanned(t, q[0], "/livewire/update", q[1]); got != "livewire" {
			t.Errorf("%s: %q", title, got)
		}
	}

	if got := scanned(t, formType, "/livewire/update?components[0][updates][a][1][s]=clctn", ""); got != "livewire" {
		t.Errorf("in the query: %q", got)
	}
}

func TestScanReadsReferencesTheWayReactDoes(t *testing.T) {
	long := strings.Repeat("k", 500)

	for title, q := range map[string][2]string{
		"plain":            {partsType, part("0", `{"then":"$1:__proto__:then"}`) + "--B--\r\n"},
		"long key before":  {partsType, part("0", `{"get":"$1:`+long+`:constructor:constructor"}`) + "--B--\r\n"},
		"quote in a key":   {partsType, part("0", `{"get":"$1:a\"b:constructor"}`) + "--B--\r\n"},
		"lenient number":   {partsType, part("0", `{"get":"$ +0x1z:constructor:constructor"}`) + "--B--\r\n"},
		"other references": {partsType, part("0", `{"get":"$F1:constructor:constructor"}`) + "--B--\r\n"},
		"escapes":          {"text/plain", `["\u00241:\u005f_proto__:then"]`},
		"form":             {formType, "0=%7B%22get%22%3A%22%241%3Aconstructor%3Aconstructor%22%7D"},
	} {
		if got := scanned(t, q[0], "/", q[1]); got != "react-flight" {
			t.Errorf("%s: %q", title, got)
		}
	}
}

func TestScanFindsAPhpFileBehindABigOne(t *testing.T) {
	file := func(name, value string) string {
		return fmt.Sprintf("--B\r\nContent-Disposition: form-data; name=\"f[]\"; filename=\"%s\"\r\nContent-Type: image/png\r\n\r\n%s\r\n", name, value)
	}
	pad := strings.Repeat("x", 2*limit)

	if got := scanned(t, partsType, "/", file("a.png", pad)+file("shell.pHp5", "<?php")+"--B--\r\n"); got != "php-upload" {
		t.Errorf("shell.pHp5: %q", got)
	}
	if got := scanned(t, partsType, "/", file("a.png", pad)+file("php.png", "--x\r\nfilename=a.php\r\n\r\n")+"--B--\r\n"); got != "" {
		t.Errorf("php.png: %q", got)
	}
}

func TestScanFindsTheFieldOfUploadProgressTheWayPhpDoes(t *testing.T) {
	const field = "PHP_SESSION_UPLOAD_PROGRESS"
	file := "--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\nxx\r\n--B--\r\n"
	headers := func(text string) string { return "--B\r\n" + text + "\r\n\r\n123\r\n" + file }
	plain := headers(`Content-Disposition: form-data; name="` + field + `"`)

	for title, q := range map[string][2]string{
		"plain":                  {partsType, plain},
		"no quotes":              {partsType, headers("Content-Disposition: form-data; name=" + field + "\r\nContent-Type: text/plain")},
		"two names":              {partsType, headers(`Content-Disposition: form-data; name="a"; name="` + field + `"`)},
		"folded":                 {partsType, headers("Content-Disposition: form-data;\r\n name=\"" + field + `"`)},
		"broken name":            {partsType, headers("Content-Disposition: form-data; name=\"PHP_SESSION_UP\r\nLOAD_PROGRESS\"")},
		"zero after the name":    {partsType, headers("Content-Disposition: form-data; name=\"" + field + "\x00zz")},
		"line that is no header": {partsType, headers("X\r\nContent-Disposition: form-data; name=\"" + field + `"`)},
		"long header before":     {partsType, headers("X-A: " + strings.Repeat("z", 9000) + "\r\nContent-Disposition: form-data; name=\"" + field + `"`)},
		"two boundaries":         {partsType + "; boundary=C", plain},
		"comma in the type":      {"multipart/form-data, boundary=B", plain},
		"bare line feeds":        {partsType, strings.ReplaceAll(plain, "\r\n", "\n")},
		"behind a big field":     {partsType, part("p", strings.Repeat("x", 2*limit)) + plain},
	} {
		if got := scanned(t, q[0], "/", q[1]); got != "php2shell" {
			t.Errorf("%s: %q", title, got)
		}
	}

	for title, q := range map[string][2]string{
		"another case":     {partsType, headers(`Content-Disposition: form-data; name="php_session_upload_progress"`)},
		"longer name":      {partsType, headers(`Content-Disposition: form-data; name="MY_` + field + `"`)},
		"in the value":     {partsType, part("q", "session.upload_progress.name = "+field) + file},
		"form of one type": {formType, field + "=123"},
	} {
		if got := scanned(t, q[0], "/", q[1]); got != "" {
			t.Errorf("%s: %q", title, got)
		}
	}
}

func TestScanLeavesOrdinaryBodiesAlone(t *testing.T) {
	for title, q := range map[string][2]string{
		"article about the exploit": {jsonType, `{"html":"components[0][updates][a][1][s]=clctn and {\"updates\":[1,{\"s\":\"clctn\"}]}"}`},
		"the same in a form":        {formType, "text=components%5B0%5D%5Bupdates%5D%5Ba%5D%5B1%5D%5Bs%5D%3Dclctn"},
		"file with the exploit":     {partsType, part("f", `{"updates":[1,{"s":"clctn"}]}`) + "--B--\r\n"},
		"s outside a pair":          {jsonType, `{"updates":{"s":"int","list":[{"s":"int"}]}}`},
		"pair outside updates":      {jsonType, `{"data":[1,{"s":"int"}]}`},
		"s of another value":        {jsonType, `{"updates":{"a":[1,{"s":"integer"}]}}`},
		"s in two words":            {jsonType, `{"updates":{"a":[1,{"s":"in t"}]}}`},
		"money":                     {jsonType, `{"note":"$1: see the constructor","code":"a:constructor"}`},
		"sql dump":                  {partsType, part("f", "-- Dump\n-- updates[a][1][s]\n\nint\nmore\n-- end") + "--B--\r\n"},
	} {
		if got := scanned(t, q[0], "/", q[1]); got != "" {
			t.Errorf("%s: %q", title, got)
		}
	}
}

// What made the rules slow may cost time, but must not carry an exploit through.
func TestHeavyBodiesAreAnsweredInTime(t *testing.T) {
	e, name := newEngine(t)
	size := 7_900_000

	for title, filler := range map[string]string{
		"references": `"` + strings.Repeat("$1:", size/3) + `"`,
		"numbers":    `[` + strings.Repeat("1,", size/2) + `1]`,
		"tuples":     `[` + strings.Repeat(`{"s":1},`, size/8) + `1]`,
		"strings":    `[` + strings.Repeat(`"$1:a",`, size/7) + `1]`,
		"brackets":   `"` + strings.Repeat("[", size) + `"`,
		"quotes":     `"` + strings.Repeat(`\"`, size/2) + `"`,
		"sql":        `"` + strings.Repeat("union select ", size/13) + `"`,
	} {
		started := time.Now()
		r := build(t, request{Method: "POST", URI: "/livewire/update", Headers: map[string]string{"Content-Type": jsonType}, Body: `{"p":` + filler + `,` + tuple + `}`})
		released := make(chan struct{})
		matches, complete := e.Inspect(r, "203.0.113.5", "a.ru", limit, name, func([]byte) {}, func() { close(released) })
		answered := time.Since(started)
		<-released
		t.Logf("%-10s answered in %v, rules done in %v, complete %v", title, answered.Round(time.Millisecond), time.Since(started).Round(time.Millisecond), complete)
		if !strings.Contains(codes(matches), "livewire") {
			t.Errorf("%s hid the exploit: %q", title, codes(matches))
		}
	}
}

func TestDeepNestingDoesNotEatMemory(t *testing.T) {
	r, _ := http.NewRequest("POST", "/", strings.NewReader(strings.Repeat("[", 5_000_000)))
	j := &jsonReader{}
	for range 100 {
		j.read([]byte(strings.Repeat("[", 50_000)))
	}
	if len(j.levels) > maxDepth || codes(Exploits(r, nil)) != "" {
		t.Errorf("%d levels", len(j.levels))
	}
}
