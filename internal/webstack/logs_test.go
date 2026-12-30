package webstack

import (
	"strings"
	"testing"
)

func TestParseAccessLogAndAppPortEdge(t *testing.T) {
	raw := strings.Join([]string{
		`{"ts":1700000001,"status":200,"size":1024,"duration":0.012,"request":{"client_ip":"203.0.113.5","method":"GET","uri":"/index.php"}}`,
		`{"ts":1700000002,"status":502,"size":128,"duration":0.5,"request":{"client_ip":"198.51.100.7","method":"POST","uri":"/wp-login.php"}}`,
		`{"ts":1700000003,"status":404,"size":64,"duration":0.002,"request":{"client_ip":"203.0.113.9","method":"GET","uri":"/missing"}}`,
	}, "\n")
	entries := ParseAccessLog(strings.NewReader(raw), "5xx", "", 50)
	if len(entries) != 1 || entries[0].Status != 502 || entries[0].URI != "/wp-login.php" {
		t.Fatalf("unexpected filtered log entries: %+v", entries)
	}
	all := ParseAccessLog(strings.NewReader(raw), "", "missing", 50)
	if len(all) != 1 || all[0].Status != 404 {
		t.Fatalf("unexpected query-filtered entries: %+v", all)
	}

	p := DefaultPaths()
	a := Account{ID: acct, UID: MinUID, WebServer: Nginx}
	s := Site{
		ID: "11111111-1111-1111-1111-111111111111", UID: MinUID, Name: "app.example.com",
		Docroot: "sites/app", AppPort: 3000,
	}
	edge, err := p.RenderEdge(s, a, false)
	if err != nil {
		t.Fatalf("RenderEdge AppPort: %v", err)
	}
	if !strings.Contains(string(edge), "reverse_proxy 127.0.0.1:3000") {
		t.Fatalf("expected reverse_proxy to 127.0.0.1:3000:\n%s", edge)
	}
}
