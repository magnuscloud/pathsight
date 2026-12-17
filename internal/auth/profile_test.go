package auth

import (
	"os"
	"path/filepath"
	"testing"
)

func TestProfileFromClientFile(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "acme.yaml"), []byte(`client: acme
pathsight:
  profile:
    stages: [Dev, Test, Prod]
    stage_labels: {test: INT}
    requested_rules:
      source: request tool
      file: requested.yaml
      sync_window: every 4 hours
      rules:
        - {destination: api.example.net, proto: tls, port: 443}
    dns:
      zone_suffixes: [Internal.Example.com]
`), 0o600)
	os.WriteFile(filepath.Join(dir, "requested.yaml"), []byte(`- {destination: 10.1.0.0/16, proto: tcp, port: 5432, removed: true, requested_at: "2026-11-01"}
`), 0o600)
	h := LoadWayfinder(dir)
	p := h.Profile
	if p == nil || p.Stages[1] != "test" || p.StageLabel("test") != "INT" || p.StageLabel("prod") != "PROD" || p.DNS.ZoneSuffixes[0] != "internal.example.com" {
		t.Fatalf("profile: %+v", p)
	}
	r := p.Requested
	if r.Source != "request tool" || r.File != "requested.yaml" || len(r.Rules) != 2 || !r.Rules[1].Removed || r.Rules[1].RequestedAt.Day() != 1 || r.Error != "" {
		t.Errorf("requested: %+v", r)
	}

	os.Remove(filepath.Join(dir, "requested.yaml"))
	if r := LoadWayfinder(dir).Profile.Requested; r.Error == "" || len(r.Rules) != 1 {
		t.Errorf("missing file: %+v", r)
	}
}
