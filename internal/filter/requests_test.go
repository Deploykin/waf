package filter

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func (s stand) detail(t *testing.T, modes string) {
	t.Helper()
	s.choose(t, "v2", modes, "")
	file := filepath.Join(s.dir, "policy.json")
	policy, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(strings.Replace(string(policy), `{"version"`, `{"details":true,"version"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
}

func (s stand) requests(t *testing.T) (list []trace) {
	t.Helper()
	text, err := os.ReadFile(filepath.Join(s.dir, "requests.log"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(text)) {
		columns := strings.SplitN(line, "\t", 3)
		record := trace{}
		if len(columns) != 3 || columns[1] != "203.0.113.5" {
			t.Fatalf("unexpected line: %s", line)
		}
		if err := json.Unmarshal([]byte(columns[2]), &record); err != nil {
			t.Fatal(err)
		}
		list = append(list, record)
	}
	return list
}

func TestKeepsNothingUnlessAsked(t *testing.T) {
	s := newStand(t, "")
	s.send("POST", "/livewire/update", attack, nil)
	if list := s.requests(t); len(list) != 0 {
		t.Errorf("kept %v", list)
	}

	s.detail(t, `{"livewire":"block"}`)
	s.send("GET", "/", "", nil)
	if list := s.requests(t); len(list) != 0 {
		t.Errorf("kept an ordinary request: %v", list)
	}
	s.send("POST", "/livewire/update", attack, nil)
	if list := s.requests(t); len(list) != 1 {
		t.Fatalf("kept %v", list)
	}

	s.choose(t, "v3", `{"livewire":"block"}`, "")
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(s.dir, "requests.log")); !os.IsNotExist(err) {
		t.Error("what was kept has outlived the mode")
	}
}

func TestKeepsTheRequestAndWhatIsWrongWithIt(t *testing.T) {
	s := newStand(t, "")
	s.detail(t, `{"livewire":"block","sqli":"watch","xss":"watch"}`)
	body := strings.Replace(attack, `{"components"`, `{"password":"hunter2","components"`, 1)
	s.send("POST", "/livewire/update?token=hunter2&id=1+UNION+SELECT+1,2,3--", body, map[string]string{
		"Cookie": "session=hunter2; lang=ru", "Authorization": "Bearer hunter2", "User-Agent": "Mozilla", "Referer": "https://shop.ru/?token=hunter2",
	})

	list := s.requests(t)
	if len(list) != 1 {
		t.Fatalf("kept %d requests", len(list))
	}
	got := list[0]
	if got.IP != "203.0.113.5" || got.Host != "shop.ru" || got.Site != "site-1" || got.Method != "POST" || got.Action != blocked || got.Status != 403 || got.At == "" || got.ID == "" {
		t.Errorf("unexpected record: %+v", got)
	}
	if got.URI != "/livewire/update?token=•••&id=1+UNION+SELECT+1,2,3--" || got.Sent != len("/livewire/update?token=hunter2&id=1+UNION+SELECT+1,2,3--") {
		t.Errorf("unexpected address: %s, %d", got.URI, got.Sent)
	}
	if !strings.Contains(s.log.String(), got.Request) {
		t.Errorf("%s is not spelled the way the event log has it: %s", got.Request, s.log)
	}
	if len(got.Rules) != 2 {
		t.Fatalf("unexpected rules: %+v", got.Rules)
	}
	if rule := got.Rules[0]; rule.Code != "livewire" || rule.Action != blocked || rule.Place != "body" || rule.Field != "components.0.updates.a.1.s" || rule.Text != "clctn" || rule.Match != "clctn" {
		t.Errorf("unexpected rule: %+v", rule)
	}
	if rule := got.Rules[1]; rule.Code != "sqli" || rule.Action != watched || rule.Place != "query" || rule.Field != "id" || rule.Text != "1 UNION SELECT 1,2,3--" || rule.Match != "UNION SELECT 1," {
		t.Errorf("unexpected rule: %+v", rule)
	}
	headers := map[string]header{}
	for _, h := range got.Headers {
		headers[h.Name] = h
	}
	if got.Headers[0].Name != "Host" || headers["User-Agent"].Value != "Mozilla" || headers["Cookie"].Value != "session, lang" || !headers["Cookie"].Hidden || !headers["Authorization"].Hidden || headers["Authorization"].Value != "" {
		t.Errorf("unexpected headers: %+v", got.Headers)
	}
	if got.Body == nil || got.Body.Size != int64(len(body)) || got.Body.Cut || !strings.Contains(got.Body.Text, "clctn") {
		t.Errorf("unexpected body: %+v", got.Body)
	}
	text, _ := os.ReadFile(filepath.Join(s.dir, "requests.log"))
	if strings.Contains(string(text), "hunter2") || strings.Contains(string(text), "X-Deploykin") {
		t.Errorf("a secret got into the journal: %s", text)
	}
}

func TestDoesNotTellTheSecretThatBrokeTheRule(t *testing.T) {
	s := newStand(t, "")
	s.detail(t, `{"log4shell":"watch"}`)
	form := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	s.send("POST", "/login", "password=%24%7Bjndi:ldap://hunter2%7D&b=1", form)
	s.send("GET", "/", "", map[string]string{"Cookie": "a=${jndi:ldap://hunter2}"})

	for _, got := range s.requests(t) {
		if len(got.Rules) != 1 || got.Rules[0].Field == "" || got.Rules[0].Text != "" || got.Rules[0].Match != "" {
			t.Errorf("unexpected rule: %+v", got.Rules)
		}
	}
	if text, _ := os.ReadFile(filepath.Join(s.dir, "requests.log")); len(text) == 0 || strings.Contains(string(text), "hunter2") {
		t.Errorf("unexpected journal: %s", text)
	}
}

func TestListsTheFieldsOfAForm(t *testing.T) {
	s := newStand(t, "")
	s.detail(t, `{"php-upload":"watch"}`)
	body := "--b\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nПривет\r\n" +
		"--b\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nhunter2\r\n" +
		"--b\r\nContent-Disposition: form-data; name=\"photo\"; filename=\"../shell.php\"\r\nContent-Type: image/png\r\n\r\n<?php hunter2\r\n--b--\r\n"
	s.send("POST", "/upload", body, map[string]string{"Content-Type": "multipart/form-data; boundary=b"})
	s.send("POST", "/upload", strings.ReplaceAll(body, "--b", "--c"), map[string]string{"Content-Type": "multipart/form-data; boundary=b"})

	text, _ := os.ReadFile(filepath.Join(s.dir, "requests.log"))
	if strings.Contains(string(text), "hunter2") {
		t.Errorf("a secret got into the journal: %s", text)
	}
	list := s.requests(t)
	if len(list) == 0 || list[0].Body == nil {
		t.Fatalf("unexpected journal: %s", text)
	}
	got := list[0].Body
	if len(got.Parts) != 3 || got.Cut || got.Text != "" {
		t.Fatalf("unexpected body: %+v", got)
	}
	if got.Parts[0] != (part{Name: "title", Value: "Привет"}) || got.Parts[1] != (part{Name: "password", Hidden: true}) || got.Parts[2] != (part{Name: "photo", File: "../shell.php", Type: "image/png"}) {
		t.Errorf("unexpected parts: %+v", got.Parts)
	}
}

func TestSaysWhenABodyCannotBeShown(t *testing.T) {
	s := newStand(t, "")
	s.detail(t, `{"sqli":"watch"}`)
	const page = "/item?id=1+UNION+SELECT+1,2,3--"
	s.send("POST", page, "\x00\x01\x02\xff\xfe\xfd", map[string]string{"Content-Type": "application/octet-stream"})
	s.send("POST", page, strings.Repeat("a", bodyKept+1), map[string]string{"Content-Type": "text/plain"})
	list := s.requests(t)
	if len(list) != 2 {
		t.Fatalf("kept %d", len(list))
	}
	if got := list[0].Body; !got.Binary || got.Text != "" || got.Size != 6 {
		t.Errorf("unexpected body: %+v", got)
	}
	if got := list[1].Body; got.Binary || !got.Cut || len(got.Text) != bodyKept || got.Size != bodyKept+1 {
		t.Errorf("unexpected body: %+v", got)
	}
}

func TestAFloodDoesNotFillTheDisk(t *testing.T) {
	s := newStand(t, "")
	s.detail(t, `{"sqli":"watch"}`)
	for range 100 {
		s.send("GET", "/item?id=1+UNION+SELECT+1,2,3--", "", nil)
	}
	// The second may change on the way.
	if got := len(s.requests(t)); got < clientRecordsPerSecond || got > 3*clientRecordsPerSecond {
		t.Errorf("kept %d requests", got)
	}
}

func TestKeepsWhatTheFilterAnswered(t *testing.T) {
	s := newCheck(t, `{"scope":"off"}`)
	s.detail(t, `{"sqli":"check","xss":"watch"}`)
	for name, try := range map[string]struct {
		uri     string
		headers map[string]string
		want    int
	}{
		"a page":           {"/?id=1+UNION+SELECT+1,2,3--", map[string]string{"Accept": "text/html"}, 403},
		"a Livewire call":  {"/?id=1+UNION+SELECT+1,2,3--", map[string]string{"X-Livewire": "1"}, 419},
		"an Inertia call":  {"/?id=1+UNION+SELECT+1,2,3--", map[string]string{"X-Inertia": "true"}, 409},
		"left to the site": {"/?q=%3Cscript%3Ealert(1)%3C/script%3E", nil, 0},
	} {
		s.send("GET", try.uri, "", try.headers)
		list := s.requests(t)
		if len(list) == 0 || list[len(list)-1].Status != try.want {
			t.Errorf("%s: %+v", name, list)
		}
	}
}
