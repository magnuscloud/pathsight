package auth

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"sigs.k8s.io/yaml"

	"github.com/magnuscloud/pathsight/internal/model"
)

// wfProfile is the optional pathsight.profile block of a client file: plain
// settings for one client's conventions. Nothing about any client is built in.
//
//	pathsight:
//	  profile:
//	    stages: [dev, test, prod]
//	    stage_labels: {test: INT}
//	    requested_rules:
//	      source: request tool        # how the UI names where requests come from
//	      file: requested-rules.yaml  # relative to the client file; or rules: inline
//	      sync_window: every 4 hours
//	    dns:
//	      hub_vpcs: [vpc-0abc]
//	      zone_suffixes: [internal.example.com]
//	      legacy_suffixes: [old.example.net]
type wfProfile struct {
	Stages      []string          `json:"stages"`
	StageLabels map[string]string `json:"stage_labels"`
	Requested   *struct {
		Source     string            `json:"source"`
		File       string            `json:"file"`
		SyncWindow string            `json:"sync_window"`
		Rules      []wfRequestedRule `json:"rules"`
	} `json:"requested_rules"`
	DNS struct {
		HubVPCs        []string `json:"hub_vpcs"`
		ZoneSuffixes   []string `json:"zone_suffixes"`
		LegacySuffixes []string `json:"legacy_suffixes"`
	} `json:"dns"`
}

// wfRequestedRule is one row of a requested-rules export.
type wfRequestedRule struct {
	Destination string   `json:"destination"`
	IPs         []string `json:"ips"`
	Proto       string   `json:"proto"`
	Port        int      `json:"port"`
	Source      string   `json:"source"`
	Account     string   `json:"account"`
	Stage       string   `json:"stage"`
	Region      string   `json:"region"`
	RuleGroup   string   `json:"rule_group"`
	Removed     bool     `json:"removed"`
	RequestedAt string   `json:"requested_at"`
}

// toModel turns the client file's profile into the estate's, reading the
// requested-rules file when one is named. A file that cannot be read leaves
// the requested rules out and says why in Source.
func (p *wfProfile) toModel(clientFile string) *model.Profile {
	if p == nil {
		return nil
	}
	out := &model.Profile{Stages: lower(p.Stages), StageLabels: map[string]string{},
		DNS: model.DNSProfile{HubVPCs: p.DNS.HubVPCs, ZoneSuffixes: lower(p.DNS.ZoneSuffixes), LegacySuffixes: lower(p.DNS.LegacySuffixes)}}
	for k, v := range p.StageLabels {
		out.StageLabels[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
	}
	if r := p.Requested; r != nil {
		req := &model.RequestedRules{Source: r.Source, SyncWindow: r.SyncWindow, ReadAt: time.Now().UTC()}
		rows := r.Rules
		if r.File != "" {
			path := r.File
			if !filepath.IsAbs(path) {
				path = filepath.Join(filepath.Dir(clientFile), path)
			}
			req.File = filepath.Base(path)
			fileRows, err := readRequested(path)
			if err != nil {
				req.Error = err.Error()
			}
			rows = append(rows, fileRows...)
		}
		for _, w := range rows {
			m := model.RequestedRule{Destination: strings.TrimSpace(w.Destination), IPs: w.IPs, Proto: strings.ToLower(w.Proto), Port: w.Port,
				Source: w.Source, Account: w.Account, Stage: strings.ToLower(w.Stage), Region: w.Region, RuleGroup: w.RuleGroup, Removed: w.Removed}
			if t, err := time.Parse(time.RFC3339, w.RequestedAt); err == nil {
				m.RequestedAt = t.UTC()
			} else if t, err := time.Parse("2006-01-02", w.RequestedAt); err == nil {
				m.RequestedAt = t.UTC()
			}
			if m.Destination != "" {
				req.Rules = append(req.Rules, m)
			}
		}
		out.Requested = req
	}
	return out
}

// readRequested reads a requested-rules export: a YAML or JSON list of rows,
// or an object with a rules list.
func readRequested(path string) ([]wfRequestedRule, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("requested rules file %s could not be read", filepath.Base(path))
	}
	var rows []wfRequestedRule
	if yaml.Unmarshal(b, &rows) == nil {
		return rows, nil
	}
	var wrap struct {
		Rules []wfRequestedRule `json:"rules"`
	}
	if err := yaml.Unmarshal(b, &wrap); err != nil {
		return nil, fmt.Errorf("requested rules file %s is not a list of rules", filepath.Base(path))
	}
	return wrap.Rules, nil
}

func lower(xs []string) []string {
	var out []string
	for _, x := range xs {
		if x = strings.ToLower(strings.TrimSpace(x)); x != "" {
			out = append(out, x)
		}
	}
	return out
}
