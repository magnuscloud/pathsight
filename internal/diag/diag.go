// Package diag builds the compact diagnostics report: what was scanned, what
// could not be read, and why, with short codes that are easy to quote from a
// photo of a screen. It works from an estate, so redacting the estate first
// redacts the report.
package diag

import (
	"fmt"
	"sort"
	"strings"

	"github.com/magnuscloud/pathsight/internal/model"
	"github.com/magnuscloud/pathsight/internal/version"
)

// Issue is one kind of failure, with every place it happened.
type Issue struct {
	Code     string   `json:"code"`    // S1, S2... sorted, short enough to read aloud
	Kind     string   `json:"kind"`    // denied or error
	Service  string   `json:"service"` // ec2, directconnect, ...
	Call     string   `json:"call"`
	AWSCode  string   `json:"awsCode"` // AccessDeniedException, ...
	Message  string   `json:"message"`
	Count    int      `json:"count"`
	Accounts []string `json:"accounts"`
	Regions  []string `json:"regions,omitempty"`
}

// AccountRow is one account's last scan result. Problem accounts sort first.
type AccountRow struct {
	Name      string `json:"name"`
	ID        string `json:"id"`
	Status    string `json:"status"` // ok, partial, failed
	Source    string `json:"source"` // live or cache
	ScannedAt string `json:"scannedAt,omitempty"`
	Skips     int    `json:"skips"`
	Error     string `json:"error,omitempty"`
}

// Report is the diagnostics screen.
type Report struct {
	Version   string         `json:"version"`
	Commit    string         `json:"commit"`
	Scan      string         `json:"scan"`
	ScannedAt string         `json:"scannedAt"`
	Redacted  bool           `json:"redacted"`
	Demo      bool           `json:"demo"`
	Accounts  int            `json:"accounts"`
	Unscanned int            `json:"unscanned"`
	Regions   int            `json:"regions"`
	Counts    map[string]int `json:"counts"`
	Denied    int            `json:"denied"`
	Errors    int            `json:"errors"`
	Issues    []Issue        `json:"issues"`
	// Accounts by scan result: how many are ok, partial, failed, and which were reused from the cache.
	AccountStatus map[string]int `json:"accountStatus"`
	Cached        int            `json:"cachedAccounts"`
	AccountRows   []AccountRow   `json:"accountRows"`
}

// Build summarises an estate.
func Build(e *model.Estate) Report {
	s := model.Summarize(e)
	r := Report{Version: version.Version, Commit: version.Commit, Scan: e.Name, ScannedAt: s.ScannedAt, Redacted: e.Redacted, Demo: e.Demo,
		Accounts: len(e.Accounts), Unscanned: s.Unscanned, Regions: len(e.Regions), Counts: s.Counts, Issues: []Issue{}}
	r.AccountStatus = map[string]int{}
	rank := map[string]int{model.StatusFailed: 0, model.StatusPartial: 1, model.StatusOK: 2, "": 3}
	for _, a := range e.Accounts {
		row := AccountRow{Name: a.Name, ID: a.ID, Status: a.Status, Source: a.Source, Skips: a.Skips, Error: a.LastError}
		if !a.ScannedAt.IsZero() {
			row.ScannedAt = a.ScannedAt.UTC().Format("2006-01-02T15:04:05Z")
		}
		if a.Status != "" {
			r.AccountStatus[a.Status]++
		}
		if a.Source == model.SourceCache {
			r.Cached++
		}
		r.AccountRows = append(r.AccountRows, row)
	}
	sort.SliceStable(r.AccountRows, func(i, j int) bool { return rank[r.AccountRows[i].Status] < rank[r.AccountRows[j].Status] })
	type key struct{ service, call, code string }
	byKey := map[key]*Issue{}
	for _, k := range e.Skipped {
		code, msg := split(k.Error)
		kk := key{k.Service, k.Call, code}
		is := byKey[kk]
		if is == nil {
			kind := "error"
			if k.Denied {
				kind = "denied"
			}
			is = &Issue{Kind: kind, Service: k.Service, Call: k.Call, AWSCode: code, Message: msg}
			byKey[kk] = is
		}
		is.Count++
		is.Accounts = addUnique(is.Accounts, k.Account)
		if k.Region != "" {
			is.Regions = addUnique(is.Regions, k.Region)
		}
		if k.Denied {
			r.Denied++
		} else {
			r.Errors++
		}
	}
	for _, is := range byKey {
		sort.Strings(is.Accounts)
		sort.Strings(is.Regions)
		r.Issues = append(r.Issues, *is)
	}
	sort.Slice(r.Issues, func(i, j int) bool {
		a, b := r.Issues[i], r.Issues[j]
		if a.Kind != b.Kind {
			return a.Kind == "denied" // permissions first: they are the usual fix
		}
		return a.Service+a.Call+a.AWSCode < b.Service+b.Call+b.AWSCode
	})
	for i := range r.Issues {
		r.Issues[i].Code = fmt.Sprintf("S%d", i+1)
	}
	return r
}

// Text renders the report as plain text for the terminal or a pasted message.
func (r Report) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "PathSight %s (%s)%s\n", r.Version, r.Commit, tag(r))
	fmt.Fprintf(&b, "Scan: %s  %s\n", r.Scan, r.ScannedAt)
	fmt.Fprintf(&b, "Accounts: %d (%d not scanned)  Regions: %d\n", r.Accounts, r.Unscanned, r.Regions)
	fmt.Fprintf(&b, "Read: %d VPCs, %d TGWs, %d attachments, %d DX links, %d firewalls, %d zones\n",
		r.Counts["vpcs"], r.Counts["transitGateways"], r.Counts["tgwAttachments"], r.Counts["dxConnections"], r.Counts["firewalls"], r.Counts["hostedZones"])
	fmt.Fprintf(&b, "Accounts: %d ok, %d partial, %d failed (%d reused from cache)\n", r.AccountStatus[model.StatusOK], r.AccountStatus[model.StatusPartial], r.AccountStatus[model.StatusFailed], r.Cached)
	for _, a := range r.AccountRows {
		if a.Status == model.StatusOK || a.Status == "" {
			continue
		}
		fmt.Fprintf(&b, "  %-7s %s  %d skipped  %s\n", strings.ToUpper(a.Status), a.Name, a.Skips, a.Error)
	}
	fmt.Fprintf(&b, "Skipped: %d denied, %d errors\n", r.Denied, r.Errors)
	for _, is := range r.Issues {
		fmt.Fprintf(&b, "\n%s  %s  %s:%s  x%d  accounts=%s\n    %s: %s\n", is.Code, strings.ToUpper(is.Kind), is.Service, is.Call, is.Count, strings.Join(is.Accounts, ","), is.AWSCode, is.Message)
	}
	return b.String()
}

func tag(r Report) string {
	switch {
	case r.Redacted && r.Demo:
		return " [redacted] [demo]"
	case r.Redacted:
		return " [redacted]"
	case r.Demo:
		return " [demo]"
	}
	return ""
}

func split(msg string) (code, rest string) {
	if i := strings.Index(msg, ": "); i > 0 && i < 60 && !strings.Contains(msg[:i], " ") {
		return msg[:i], msg[i+2:]
	}
	return "Error", msg
}

func addUnique(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}
