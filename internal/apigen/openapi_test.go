package apigen

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestOpenAPISpecJSONAndYAML(t *testing.T) {
	if len(Catalog()) < 40 {
		t.Fatalf("expected >=40 documented API endpoints, got %d", len(Catalog()))
	}
	raw, err := SpecJSON("https://panel.example.com", "UltraPanel")
	if err != nil {
		t.Fatalf("SpecJSON: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("invalid OpenAPI JSON: %v", err)
	}
	if doc["openapi"] != "3.1.0" {
		t.Fatalf("unexpected openapi version %v", doc["openapi"])
	}
	paths, ok := doc["paths"].(map[string]any)
	if !ok || paths["/api/v1/sites/{id}/redirect"] == nil || paths["/api/v1/dns/cluster"] == nil || paths["/api/v1/mail/queue"] == nil {
		t.Fatalf("missing expected parity paths in spec")
	}

	yml := string(SpecYAML("https://panel.example.com", "UltraPanel"))
	for _, want := range []string{`openapi: "3.1.0"`, `/api/v1/apps`, `/api/v1/git`, `BearerAuth`} {
		if !strings.Contains(yml, want) {
			t.Fatalf("YAML spec missing %q", want)
		}
	}
}
