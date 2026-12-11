package cli

import (
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/magnuscloud/pathsight/internal/auth"
	"github.com/magnuscloud/pathsight/internal/collect"
)

func newCacheCommand() *cobra.Command {
	var forget []string
	var forgetAll bool
	cmd := &cobra.Command{
		Use:   "cache",
		Short: "Show what each account's last scan returned, and forget entries",
		Long: `A scan keeps what it read from each account. The next scan reuses accounts that
were read completely (OK) and scans only new, failed and partial ones, so the
accounts that keep having problems stand out. Forget an account to scan it
again, or use "pathsight scan --refresh" to scan everything again.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			paths, err := auth.DefaultPaths()
			if err != nil {
				return err
			}
			c := collect.FileCache{Dir: paths.Cache}
			ids := forget
			if forgetAll {
				for _, e := range c.Entries() {
					ids = append(ids, e.ID)
				}
			}
			for _, id := range ids {
				if err := c.Forget(id); err != nil {
					return err
				}
			}
			if len(ids) > 0 {
				fmt.Fprintf(cmd.OutOrStdout(), "Forgot %d cached accounts.\n", len(ids))
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "ACCOUNT\\tROLE\\tSTATUS\\tAGE\\tSKIPPED\\tFIRST PROBLEM")
			for _, e := range c.Entries() {
				fmt.Fprintf(tw, "%s (%s)\\t%s\\t%s\\t%s\\t%d\\t%s\n", e.Name, e.ID, e.Role, strings.ToUpper(e.Status), Age(e.ScannedAt), e.Skips, e.Error)
			}
			return tw.Flush()
		},
	}
	cmd.Flags().StringSliceVar(&forget, "forget", nil, "account IDs to scan again next time")
	cmd.Flags().BoolVar(&forgetAll, "forget-all", false, "forget every cached account")
	return cmd
}
