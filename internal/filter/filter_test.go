package filter

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

const attack = `{"components":[{"updates":{"a":[["x"],{"s":"clctn","class":"X"}]}}]}`

type stand struct {
	*Filter
	log *bytes.Buffer
	dir string
}

func newStand(t *testing.T, sites string) stand {
	t.Helper()
	dir := t.TempDir()
	rules, err := os.ReadFile("../engine/testdata/rules.conf")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "rules.conf"), rules, 0o600); err != nil {
		t.Fatal(err)
	}
	s := stand{log: &bytes.Buffer{}, dir: dir}
	s.choose(t, "v1", `{"livewire":"block","react-flight":"block","sqli":"watch"}`, sites)
	s.Filter, err = New(Config{RulesFile: filepath.Join(dir, "rules.conf"), PolicyFile: filepath.Join(dir, "policy.json"), RequestsFile: filepath.Join(dir, "requests.log"), Version: "test", BodyLimit: 1 << 20}, NewLog(s.log))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (s stand) choose(t *testing.T, version, modes, sites string) {
	t.Helper()
	rules, err := os.ReadFile("../engine/testdata/codes.json")
	if err != nil {
		t.Fatal(err)
	}
	policy := `{"version":"` + version + `","key":"0123456789abcdef0123456789abcdef","rules":` + string(rules) + `,"trusted":["198.51.100.7"],"never_ban":["10.0.0.0/8"],"own":["192.0.2.80"],"default":{"modes":` + modes + `,"allow":[]},"sites":{` + sites + `}}`
	if err := os.WriteFile(filepath.Join(s.dir, "policy.json"), []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (s stand) send(method, uri, body string, headers map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, uri, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Deploykin-Client", "203.0.113.5")
	r.Header.Set("X-Deploykin-Host", "shop.ru")
	r.Header.Set("X-Deploykin-Site", "site-1")
	for name, value := range headers {
		r.Header.Set(name, value)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func passed(w *httptest.ResponseRecorder) bool {
	return w.Code == http.StatusOK && w.Header().Get("X-Accel-Redirect") == passLocation
}

func TestBlocksWatchesAndPasses(t *testing.T) {
	s := newStand(t, "")

	if w := s.send("POST", "/livewire/update?token=secret", attack, nil); w.Code != http.StatusForbidden || w.Header().Get("X-Accel-Redirect") != "" {
		t.Fatalf("the exploit got %d", w.Code)
	}
	line := s.log.String()
	if !regexp.MustCompile(`^203\.0\.113\.5 \[[^\]]+\] action=block ban=1 site=site-1 host=shop\.ru rule=livewire hit=\d+ status=403 "POST /livewire/update"\n$`).MatchString(line) {
		t.Errorf("unexpected line: %s", line)
	}

	s.log.Reset()
	if w := s.send("GET", "/item?id=1+UNION+SELECT+1,2,3", "", nil); !passed(w) {
		t.Errorf("a watched request got %d", w.Code)
	}
	if line := s.log.String(); !strings.Contains(line, " action=watch ban=0 ") || !strings.Contains(line, " rule=sqli ") || !strings.Contains(line, " status=pass ") {
		t.Errorf("unexpected line: %s", line)
	}

	s.log.Reset()
	if w := s.send("POST", "/contact", `{"name":"Ivan"}`, nil); !passed(w) || s.log.Len() != 0 {
		t.Errorf("an ordinary form got %d and left %q", w.Code, s.log.String())
	}
}

func TestLeavesAloneWhomItWasToldTo(t *testing.T) {
	s := newStand(t, `"off":{"modes":{"livewire":"off"},"allow":[]}`)

	if !passed(s.send("POST", "/livewire/update", attack, map[string]string{"X-Deploykin-Client": "198.51.100.7"})) {
		t.Error("a trusted address was stopped")
	}
	if !passed(s.send("POST", "/livewire/update", attack, map[string]string{"X-Deploykin-Site": "off"})) {
		t.Error("a site with the rules off was filtered")
	}
	s.log.Reset()
	if w := s.send("POST", "/livewire/update", attack, map[string]string{"X-Deploykin-Client": "10.0.0.4"}); w.Code != http.StatusForbidden || !strings.Contains(s.log.String(), "action=block ban=0 ") {
		t.Errorf("behind a balancer: %d %s", w.Code, s.log.String())
	}
}

func TestVisitorCannotForgeALine(t *testing.T) {
	s := newStand(t, "")
	s.send("POST", "/a%0A198.51.100.1%20[x]%20action=block%20ban=1%20", attack, map[string]string{"X-Deploykin-Host": "x action=block\tban=1 [", "X-Deploykin-Client": "203.0.113.5"})
	if lines := strings.Count(s.log.String(), "\n"); lines != 1 || !strings.Contains(s.log.String(), " host=x_action_block_ban_1_[ ") {
		t.Errorf("%d lines: %s", lines, s.log.String())
	}
}

func TestBrokenReloadKeepsThePreviousRules(t *testing.T) {
	s := newStand(t, "")

	if err := os.WriteFile(filepath.Join(s.dir, "policy.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if s.Reload() == nil {
		t.Fatal("a broken policy was accepted")
	}
	if w := s.send("POST", "/livewire/update", attack, nil); w.Code != http.StatusForbidden {
		t.Errorf("protection was lost: %d", w.Code)
	}

	s.choose(t, "v2", `{"livewire":"watch"}`, "")
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	if !passed(s.send("POST", "/livewire/update", attack, nil)) {
		t.Error("the new policy is not in force")
	}
	w := httptest.NewRecorder()
	s.Status().ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	var status Status
	if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil || status.PolicyVersion != "v2" || status.Blocked != 1 || status.Watched != 1 || len(status.RulesVersion) != 12 {
		t.Errorf("status %+v, %v", status, err)
	}
}

func TestFloodNeitherOpensTheWayNorStopsVisitors(t *testing.T) {
	s := newStand(t, "")
	for range parallel {
		s.slots <- struct{}{}
	}
	if w := s.send("POST", "/livewire/update", attack, nil); w.Code != http.StatusForbidden {
		t.Errorf("the exploit got %d", w.Code)
	}
	if w := s.send("POST", "/livewire/update", `{"components":[{"updates":{"name":"Ivan"}}]}`, nil); !passed(w) {
		t.Errorf("an ordinary update got %d", w.Code)
	}
	if !passed(s.send("GET", "/item?id=1+UNION+SELECT+1,2,3", "", nil)) {
		t.Error("the other rules must be skipped, not waited for")
	}
	if s.unchecked.Load() != 3 || s.blocked.Load() != 1 {
		t.Errorf("%d unchecked, %d blocked", s.unchecked.Load(), s.blocked.Load())
	}
}

func TestSlotsComeBack(t *testing.T) {
	s := newStand(t, "")
	for range parallel * 3 {
		s.send("POST", "/livewire/update", attack, nil)
	}
	for range 100 {
		if len(s.slots) == 0 {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Errorf("%d slots are still taken", len(s.slots))
}

func TestLogIsCutDuringAFlood(t *testing.T) {
	out := &bytes.Buffer{}
	log := NewLog(out)
	for time.Now().Nanosecond() > 500_000_000 {
		time.Sleep(10 * time.Millisecond)
	}
	for range linesPerSecond {
		log.write(event{outcome: blocked, client: "203.0.113.5", code: "livewire", method: "POST", path: "/"})
	}
	if lines := strings.Count(out.String(), "\n"); lines != clientLinesPerSecond {
		t.Errorf("%d lines from one client", lines)
	}
	log.write(event{outcome: blocked, client: "203.0.113.6", code: "livewire", method: "POST", path: "/"})
	if !strings.Contains(out.String(), "203.0.113.6 ") {
		t.Error("one client hid another")
	}
	for i := range linesPerSecond * 2 {
		log.write(event{outcome: blocked, client: "2001:db8::" + strconv.Itoa(i), code: "livewire", method: "POST", path: "/"})
	}
	if lines := strings.Count(out.String(), "\n"); lines != linesPerSecond {
		t.Errorf("%d lines in all", lines)
	}
}

func TestFileKeepsOnePreviousPart(t *testing.T) {
	name := filepath.Join(t.TempDir(), "events.log")
	f, err := OpenFile(name, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"one..\n", "two..\n", "three\n"} {
		if _, err := f.Write([]byte(line)); err != nil {
			t.Fatal(err)
		}
	}
	current, _ := os.ReadFile(name)
	previous, _ := os.ReadFile(name + ".1")
	if string(current) != "three\n" || string(previous) != "two..\n" {
		t.Errorf("current %q, previous %q", current, previous)
	}
}
