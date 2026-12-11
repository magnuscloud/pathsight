package cli

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/magnuscloud/pathsight/internal/auth"
	"github.com/magnuscloud/pathsight/internal/demo"
	"github.com/magnuscloud/pathsight/internal/diag"
	"github.com/magnuscloud/pathsight/internal/model"
	"github.com/magnuscloud/pathsight/internal/redact"
	"github.com/magnuscloud/pathsight/internal/snapshot"
)

func newDiagnosticsCommand() *cobra.Command {
	var useDemo, redactAll bool
	var scan string
	cmd := &cobra.Command{
		Use:   "diagnostics",
		Short: "Print a compact report of the last scan: counts and every skipped or denied call",
		Long: `Prints what was scanned and what could not be read, with short codes (S1, S2...)
that are easy to quote. Use --redact before pasting or photographing it: account
IDs, ARNs, IPs, CIDRs and names are replaced with stable placeholders.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var e *model.Estate
			if useDemo {
				e = demo.Estate()
			} else {
				paths, err := auth.DefaultPaths()
				if err != nil {
					return err
				}
				st := snapshot.NewStore(paths)
				if scan == "" {
					e, _, err = st.Latest()
				} else {
					e, err = st.Load(scan)
				}
				if err != nil {
					return fmt.Errorf("no scan to report on (run `pathsight scan`, or use --demo): %w", err)
				}
			}
			if redactAll {
				e = redact.Estate(e)
			}
			fmt.Fprint(cmd.OutOrStdout(), diag.Build(e).Text())
			return nil
		},
	}
	cmd.Flags().BoolVar(&useDemo, "demo", false, "report on the demo estate")
	cmd.Flags().BoolVar(&redactAll, "redact", false, "replace account IDs, ARNs, IPs, CIDRs and names with placeholders")
	cmd.Flags().StringVar(&scan, "scan", "", "scan id (default: the latest)")
	return cmd
}
