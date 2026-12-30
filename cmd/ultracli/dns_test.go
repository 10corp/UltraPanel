package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestLoadDNSCredsInputSecurityAndFormats(t *testing.T) {
	dir := t.TempDir()

	// World/group-readable credentials file must fail closed.
	loose := filepath.Join(dir, "loose.conf")
	if err := os.WriteFile(loose, []byte("api_token=secret123\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadDNSCredsInput(loose); err == nil {
		t.Fatal("expected loose 0644 creds file to be rejected")
	}

	// Strict 0600 KEY=VALUE format works cleanly.
	kv := filepath.Join(dir, "kv.conf")
	if err := os.WriteFile(kv, []byte("# comment\napi_token='cf-tok-9999'\nnameservers=\"ns1.cf.example,ns2.cf.example\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := loadDNSCredsInput(kv)
	if err != nil {
		t.Fatalf("loadDNSCredsInput kv: %v", err)
	}
	want := map[string]string{
		"api_token":   "cf-tok-9999",
		"nameservers": "ns1.cf.example,ns2.cf.example",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("kv parsed = %+v, want %+v", got, want)
	}

	// Strict 0600 JSON format works cleanly.
	js := filepath.Join(dir, "creds.json")
	if err := os.WriteFile(js, []byte(`{"access_key_id":"AKIA123","secret_access_key":"sec456"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	gotJSON, err := loadDNSCredsInput(js)
	if err != nil {
		t.Fatalf("loadDNSCredsInput json: %v", err)
	}
	if gotJSON["access_key_id"] != "AKIA123" || gotJSON["secret_access_key"] != "sec456" {
		t.Fatalf("json parsed = %+v", gotJSON)
	}
}

func TestDNSProviderCatalogSubcommand(t *testing.T) {
	if err := run([]string{"--json", "dns-provider", "catalog"}); err != nil {
		t.Fatalf("ultracli dns-provider catalog failed: %v", err)
	}
}
