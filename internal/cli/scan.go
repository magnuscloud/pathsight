package cli

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/spf13/cobra"

	"github.com/magnuscloud/pathsight/internal/auth"
	"github.com/magnuscloud/pathsight/internal/collect"
	"github.com/magnuscloud/pathsight/internal/model"
	"github.com/magnuscloud/pathsight/internal/redact"
	"github.com/magnuscloud/pathsight/internal/snapshot"
)

func newScanCommand() *cobra.Command {
	var regions []string
	var name string
	var redactAll bool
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
			st, err := auth.LoadState(e.paths)
			if err != nil {
				return err
			}
			if len(st.Accounts) == 0 {
				return fmt.Errorf("no accounts yet: run `pathsight login` or `pathsight sts` first")
			}
			hints := auth.LoadWayfinder()
			if len(regions) == 0 {
				regions = st.Regions
				if hints != nil && len(hints.Regions) > 0 {
					regions = hints.Regions
				}
			}
			pinned := map[string]string{}
			var onprem []model.OnPremSite
			client := ""
			if hints != nil {
				client = hints.Client
				for id, a := range hints.Accounts {
					if a.PathSightRole != "" {
						pinned[id] = a.PathSightRole
					}
				}
				for _, s := range hints.OnPrem {
					onprem = append(onprem, model.OnPremSite{Name: s.Name, CIDRs: s.CIDRs, DNSServers: s.DNSServers, DNSDomains: s.DNSDomains, Source: "client-file"})
				}
			}
			if name == "" {
				name = client
			}
			if name == "" {
				name = "estate"
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			out := cmd.OutOrStdout()
			start := time.Now()
			opts := collect.Options{
				Name: name, Client: client, Accounts: st.Accounts, Regions: regions, Clients: collect.SDK{},
				PinnedRoles: pinned, OnPrem: onprem,
				Config: func(a auth.Account, region string) aws.Config {
					cfg := auth.AccountConfig(region, e.auth.Provider(e.paths, st.SSO, a))
					cfg.RetryMaxAttempts = 8
					return cfg
				},
				Progress: func(p collect.Progress) { fmt.Fprintf(out, "  %d/%d accounts read (%s)\n", p.Done, p.Total, p.Account) },
			}
			fmt.Fprintf(out, "Scanning %d accounts (read-only)...\n", countScannable(st.Accounts))
			est, err := collect.Scan(ctx, opts)
			if err != nil {
				return err
			}
			id, err := snapshot.NewStore(e.paths).Save(est)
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
	cmd.Flags().BoolVar(&redactAll, "redact", false, "redact account IDs, names, IPs and CIDRs in what is printed (the saved scan is unchanged)")
	cmd.Flags().StringVar(&name, "name", "", "a name for this scan (default: the client file's name)")
	return cmd
}

func countScannable(as []auth.Account) int {
	n := 0
	for _, a := range as {
		if !a.Skip {
			n++
		}
	}
	return n
}

func printSummary(out interface{ Write([]byte) (int, error) }, e *model.Estate) {
	s := model.Summarize(e)
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "\nACCOUNT\tROLE\tSCANNED\n")
	for _, a := range e.Accounts {
		fmt.Fprintf(tw, "%s (%s)\t%s\t%v\n", a.Name, a.ID, a.Role, a.Scanned)
	}
	_ = tw.Flush()
	fmt.Fprintf(out, "\n%d VPCs, %d Transit Gateways, %d attachments, %d Direct Connect links, %d firewalls, %d hosted zones.\n",
		s.Counts["vpcs"], s.Counts["transitGateways"], s.Counts["tgwAttachments"], s.Counts["dxConnections"], s.Counts["firewalls"], s.Counts["hostedZones"])
	if s.Skipped > 0 {
		fmt.Fprintf(out, "%d calls or accounts were skipped (missing permission or error); they are listed in the UI and never counted as passed.\n", s.Skipped)
	}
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
