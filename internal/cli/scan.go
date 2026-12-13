package cli

import (
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/magnuscloud/pathsight/internal/auth"
	"github.com/magnuscloud/pathsight/internal/azure"
	"github.com/magnuscloud/pathsight/internal/collect"
	"github.com/magnuscloud/pathsight/internal/model"
	"github.com/magnuscloud/pathsight/internal/redact"
	"github.com/magnuscloud/pathsight/internal/runscan"
	"github.com/magnuscloud/pathsight/internal/snapshot"
)

func newScanCommand() *cobra.Command {
	var regions []string
	var name string
	var redactAll, refresh, azureScan bool
	var rescan []string
	var maxAge time.Duration
	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Read every account and region into a saved snapshot (read-only)",
		Long: `Assumes the chosen read-only role in every account, reads networking and DNS
configuration with Describe, List and Get calls only, and saves one snapshot
in ~/.pathsight/scans. Accounts or calls that could not be read are recorded
as skipped; a skipped check is never reported as passed.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			e, err := newEnv()
			if err != nil {
				return err
			}
			if azureScan {
				return scanAzure(cmd, e.paths, name, refresh, rescan, maxAge, redactAll)
			}
			st, err := auth.LoadState(e.paths)
			if err != nil {
				return err
			}
			if len(st.Accounts) == 0 {
				return fmt.Errorf("no accounts yet: run `pathsight login` or `pathsight sts` first")
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			out := cmd.OutOrStdout()
			start := time.Now()
			fmt.Fprintf(out, "Scanning %d accounts (read-only)...\n", countScannable(st.Accounts))
			id, est, err := runscan.Run(ctx, e.paths, e.auth, st, runscan.Options{Name: name, Regions: regions, Force: refresh, Only: rescan, MaxAge: maxAge,
				Progress: func(p collect.Progress) {
					src := "read"
					if p.Cached {
						src = "cached, not scanned again"
					}
					fmt.Fprintf(out, "  %d/%d %s (%s)\n", p.Done, p.Total, p.Account, src)
				}})
			if err != nil {
				return err
			}
			shown := est
			if redactAll {
				shown = redact.Estate(est) // the saved snapshot is never redacted; only what is printed
			}
			printSummary(out, shown)
			fmt.Fprintf(out, "\nSaved scan %s in %s (%s). Next: pathsight serve\n", id, e.paths.Scans, time.Since(start).Round(time.Second))
			return nil
		},
	}
	cmd.Flags().StringSliceVar(&regions, "regions", nil, "regions to scan (default: every enabled region)")
	cmd.Flags().BoolVar(&refresh, "refresh", false, "scan every account again, ignoring what is cached")
	cmd.Flags().StringSliceVar(&rescan, "rescan", nil, "scan only these account IDs again; reuse the cache for the rest")
	cmd.Flags().DurationVar(&maxAge, "max-age", 0, "treat cached accounts older than this as stale, e.g. 24h (default: never)")
	cmd.Flags().BoolVar(&redactAll, "redact", false, "redact account IDs, names, IPs and CIDRs in what is printed (the saved scan is unchanged)")
	cmd.Flags().StringVar(&name, "name", "", "a name for this scan (default: the client file's name)")
	cmd.Flags().BoolVar(&azureScan, "azure", false, "scan the Azure subscriptions chosen on Connect Azure instead of AWS accounts (--rescan takes subscription IDs)")
	return cmd
}

// scanAzure reads the chosen Azure subscriptions with the saved Azure sign-in.
func scanAzure(cmd *cobra.Command, paths auth.Paths, name string, refresh bool, rescan []string, maxAge time.Duration, redactAll bool) error {
	c := azure.NewClient(paths.Home)
	if user, tenant := c.SignedIn(); user == "" && tenant == "" {
		return fmt.Errorf("not signed in to Azure: run `pathsight serve` and use Connect Azure first")
	}
	ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	out := cmd.OutOrStdout()
	start := time.Now()
	fmt.Fprintln(out, "Scanning Azure subscriptions (read-only, GET calls only)...")
	id, est, err := runscan.RunAzure(ctx, paths, c, runscan.Options{Name: name, Force: refresh, Only: rescan, MaxAge: maxAge,
		Progress: func(p collect.Progress) {
			src := "read"
			if p.Cached {
				src = "cached, not scanned again"
			}
			fmt.Fprintf(out, "  %d/%d %s (%s)\n", p.Done, p.Total, p.Account, src)
		}})
	if err != nil {
		return err
	}
	shown := est
	if redactAll {
		shown = redact.Estate(est)
	}
	printSummary(out, shown)
	fmt.Fprintf(out, "\nSaved scan %s in %s (%s). Next: pathsight serve\n", id, paths.Scans, time.Since(start).Round(time.Second))
	return nil
}

func countScannable(as []auth.Account) int {
	n := 0
	for _, a := range as {
		if !a.Skip && a.Role != "" {
			n++
		}
	}
	return n
}

func printSummary(out interface{ Write([]byte) (int, error) }, e *model.Estate) {
	s := model.Summarize(e)
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "\nACCOUNT\tROLE\tSTATUS\tSOURCE\tAGE\tSKIPPED\n")
	for _, a := range e.Accounts {
		fmt.Fprintf(tw, "%s (%s)\t%s\t%s\t%s\t%s\t%d\n", a.Name, a.ID, a.Role, strings.ToUpper(a.Status), a.Source, Age(a.ScannedAt), a.Skips)
	}
	_ = tw.Flush()
	if e.Provider == model.ProviderAzure {
		fmt.Fprintf(out, "\n%d VNets, %d subnets, %d peerings, %d route tables, %d Azure Firewalls.\n",
			s.Counts["vpcs"], s.Counts["subnets"], s.Counts["peerings"], s.Counts["routeTables"], s.Counts["firewalls"])
		printInternetRoutes(out, e)
	} else {
		fmt.Fprintf(out, "\n%d VPCs, %d Transit Gateways, %d attachments, %d Direct Connect links, %d firewalls, %d hosted zones.\n",
			s.Counts["vpcs"], s.Counts["transitGateways"], s.Counts["tgwAttachments"], s.Counts["dxConnections"], s.Counts["firewalls"], s.Counts["hostedZones"])
	}
	if s.Skipped > 0 {
		fmt.Fprintf(out, "%d calls or accounts were skipped (missing permission or error); they are listed in the UI and never counted as passed.\n", s.Skipped)
	}
}

// printInternetRoutes shows where each Azure subnet's internet traffic goes,
// from the calculated effective routes. They are worked out from the route
// tables and peerings the scan read; Azure's own effective routes come from a
// POST action that PathSight never calls.
func printInternetRoutes(out interface{ Write([]byte) (int, error) }, e *model.Estate) {
	vnets := map[string]string{}
	for _, v := range e.VPCs {
		vnets[strings.ToLower(v.ID)] = v.Name
	}
	fws := map[string]string{}
	for _, f := range e.Firewalls {
		for _, ep := range f.Endpoints {
			if ep.IP != "" {
				fws[ep.IP] = f.Name
			}
		}
	}
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	n := 0
	for _, sn := range e.Subnets {
		if len(sn.EffectiveRoutes) == 0 {
			continue
		}
		if n == 0 {
			fmt.Fprintln(out, "\nInternet traffic (0.0.0.0/0) per subnet, calculated from route tables and peerings:")
			fmt.Fprintln(tw, "VNET\tSUBNET\tGOES TO\tFROM")
		}
		n++
		to, from := "nowhere (no route)", ""
		for _, r := range sn.EffectiveRoutes {
			if r.Destination != "0.0.0.0/0" || r.State != "active" {
				continue
			}
			from = "system route"
			if r.Origin == azure.OriginUser {
				from = "route table"
			}
			switch r.TargetKind {
			case "igw":
				to = "internet directly"
			case "blackhole":
				to = "dropped"
			case "appliance":
				to = "appliance " + r.TargetID
				if name, ok := fws[r.TargetID]; ok {
					to = "firewall " + name + " (" + r.TargetID + ")"
				}
			default:
				to = strings.TrimSpace(r.TargetKind + " " + r.TargetID)
			}
			break
		}
		vnet := vnets[strings.ToLower(sn.VPCID)]
		if vnet == "" {
			vnet = sn.VPCID
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", vnet, sn.Name, to, from)
	}
	_ = tw.Flush()
}

func newScansCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "scans",
		Short: "List saved scans",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			paths, err := auth.DefaultPaths()
			if err != nil {
				return err
			}
			list, err := snapshot.NewStore(paths).List()
			if err != nil {
				return err
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "ID\tNAME\tACCOUNTS\tSKIPPED")
			for _, i := range list {
				fmt.Fprintf(tw, "%s\t%s\t%d\t%d\n", i.ID, i.Name, i.Accounts, i.Skipped)
			}
			return tw.Flush()
		},
	}
}

// Age is a short "3h" or "2d" for how long ago t was.
func Age(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return "now"
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	return fmt.Sprintf("%dd", int(d.Hours()/24))
}
