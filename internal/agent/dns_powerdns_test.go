package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/dnszone"
)

func TestDNSReconcilerPowerDNSPrimaryAndTLSA(t *testing.T) {
	var created, deleted bool
	var lastZone dnszone.PowerDNSZone
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && !created:
			http.NotFound(w, r)
		case r.Method == http.MethodPost:
			created = true
			_ = json.NewDecoder(r.Body).Decode(&lastZone)
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodDelete:
			deleted = true
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	specs, _ := OpenSpecStore(filepath.Join(t.TempDir(), "specs"))
	r := &DNSReconciler{
		PowerDNS: &dnszone.PowerDNSClient{BaseURL: srv.URL, APIKey: "k"},
		FS:       &DryFS{},
		Specs:    specs,
	}
	if err := r.Init(); err != nil {
		t.Fatal(err)
	}

	const zid = "0195f6a0-0000-7000-8000-000000000099"
	tlsa := "3 1 1 " + strings.Repeat("ab", 32)
	conds, err := r.Apply(context.Background(), zid, &agentv1.DNSZoneSpec{
		Origin: "example.com.",
		Serial: 2026122401,
		Records: []*agentv1.DNSZoneSpec_Record{
			{Name: "@", Type: "NS", Ttl: 3600, Content: "ns1.host.net"},
			{Name: "_443._tcp", Type: "TLSA", Ttl: 3600, Content: tlsa, Comment: "Edge DANE"},
		},
	}, false)
	if err != nil || !created || len(conds) != 1 || !conds[0].GetStatus() {
		t.Fatalf("Apply PowerDNS: conds=%v err=%v created=%v", conds, err, created)
	}
	var sawTLSA bool
	for _, rr := range lastZone.RRSets {
		if rr.Type == "TLSA" && len(rr.Comments) == 1 && rr.Comments[0].Content == "Edge DANE" {
			sawTLSA = true
		}
	}
	if !sawTLSA {
		t.Fatalf("PowerDNS payload missing TLSA/comment: %+v", lastZone)
	}

	if _, err := r.Apply(context.Background(), zid, &agentv1.DNSZoneSpec{Origin: "example.com."}, true); err != nil || !deleted {
		t.Fatalf("Delete PowerDNS: err=%v deleted=%v", err, deleted)
	}
}
