package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/magnuscloud/pathsight/internal/auth"
)

type env struct {
	paths auth.Paths
	api   auth.Factory
	auth  *auth.Auth
}

func newEnv() (*env, error) {
	paths, err := auth.DefaultPaths()
	if err != nil {
		return nil, err
	}
	api := auth.SDK{}
	a, err := auth.NewAuth(api)
	if err != nil {
		return nil, err
	}
	return &env{paths: paths, api: api, auth: a}, nil
}

func newLoginCommand() *cobra.Command {
	var c auth.SSOConfig
	var noBrowser bool
	cmd := &cobra.Command{
		Use:   "login",
		Short: "Sign in to AWS SSO (IAM Identity Center) in your browser",
		Long: `Signs in with the OIDC device flow and lists the accounts and roles you can
use. Defaults come from the saved sign-in or from a Wayfinder client file
(~/.wayfinder/clients/*.yaml). Read-only permission sets are preferred.`,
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
			hints := auth.LoadWayfinder()
			if c.StartURL == "" {
				c.StartURL = st.SSO.StartURL
			}
			if c.Region == "" {
				c.Region = st.SSO.Region
			}
			if hints != nil && c.StartURL == "" {
				c = hints.SSO
			}
			if c.StartURL == "" || c.Region == "" {
				return errors.New("pass --start-url (your SSO portal, e.g. https://my-org.awsapps.com/start) and --region (where IAM Identity Center runs)")
			}
			if err := auth.ValidateSSO(c); err != nil {
				return err
			}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			dev, err := e.auth.Start(ctx, c)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "Sign in to AWS SSO in your browser:\n\n  %s\n\nCheck that it shows this code: %s\n\nWaiting for you to approve (Ctrl+C to cancel)...\n", dev.VerificationURIComplete, dev.UserCode)
			if !noBrowser {
				openBrowser(dev.VerificationURIComplete)
			}
			tok, err := e.auth.Wait(ctx, dev)
			if err != nil {
				return err
			}
			if st.SSO.StartURL != "" && !strings.EqualFold(st.SSO.StartURL, c.StartURL) {
				st.Accounts = nil
			}
			st.SSO = c
			accounts, err := auth.ListAccounts(ctx, e.api.SSO(c.Region), tok.AccessToken)
			if err != nil {
				return err
			}
			st.Accounts = auth.MergeAccounts(accounts, st.Accounts, nil)
			for i := range st.Accounts {
				if r := hints.RoleFor(st.Accounts[i].ID); r != "" && contains(st.Accounts[i].Roles, r) && st.Accounts[i].Role == "" {
					st.Accounts[i].Role = r
				}
			}
			if err := auth.SaveState(e.paths, st); err != nil {
				return err
			}
			fmt.Fprintf(out, "\nSigned in. You can use %d AWS accounts. Next: pathsight scan\n", len(st.Accounts))
			return nil
		},
	}
	cmd.Flags().StringVar(&c.StartURL, "start-url", "", "AWS SSO start URL (remembered for next time)")
	cmd.Flags().StringVar(&c.Region, "region", "", "region of your IAM Identity Center (remembered for next time)")
	cmd.Flags().BoolVar(&noBrowser, "no-browser", false, "print the sign-in link instead of opening it")
	return cmd
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func newSTSCommand() *cobra.Command {
	var name, file, forget string
	cmd := &cobra.Command{
		Use:   "sts",
		Short: "Sign in with pasted temporary AWS credentials instead of SSO",
		Long: `Paste the temporary credentials your AWS access portal shows (PowerShell,
bash, cmd or credentials-file lines, or the JSON from aws sts), then press
Ctrl+Z Enter (Windows) or Ctrl+D. PathSight checks them with
sts:GetCallerIdentity and keeps them in ~/.pathsight/credentials, readable
only by you.

  pathsight sts --name sandbox
  pathsight sts --file keys.txt
  pathsight sts --forget 123456789012`,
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
			if forget != "" {
				a := st.Account(forget)
				if a == nil || a.Auth != auth.AuthSTS {
					return fmt.Errorf("no pasted credentials for account %s", forget)
				}
				var keep []auth.Account
				for _, x := range st.Accounts {
					if x.ID != forget {
						keep = append(keep, x)
					}
				}
				st.Accounts = keep
				if err := auth.RemoveSTS(e.paths, forget); err != nil {
					return err
				}
				if err := auth.SaveState(e.paths, st); err != nil {
					return err
				}
				fmt.Fprintln(cmd.OutOrStdout(), "Forgot the pasted credentials for", forget)
				return nil
			}
			var text []byte
			if file != "" {
				text, err = os.ReadFile(file)
			} else {
				fmt.Fprintln(cmd.ErrOrStderr(), "Paste the credentials, then press Ctrl+Z Enter (Windows) or Ctrl+D:")
				text, err = io.ReadAll(io.LimitReader(cmd.InOrStdin(), 64<<10))
			}
			if err != nil {
				return err
			}
			c, err := auth.ParseSTS(string(text))
			if err != nil {
				return err
			}
			id, err := auth.VerifySTS(cmd.Context(), e.api, c)
			if err != nil {
				return err
			}
			acct := auth.STSAccount(id, name, c)
			if old := st.Account(id.Account); old != nil {
				if old.UsesSSO() {
					return fmt.Errorf("account %s is already connected through AWS SSO", id.Account)
				}
				if name == "" {
					acct.Name = old.Name
				}
				*old = acct
			} else {
				st.Accounts = append(st.Accounts, acct)
			}
			if err := auth.SaveSTS(e.paths, id.Account, c); err != nil {
				return err
			}
			if err := auth.SaveState(e.paths, st); err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "Signed in to account %s as %s.\n", id.Account, id.Arn)
			if !c.Temporary() {
				fmt.Fprintln(out, "Note: these are long-term access keys. Temporary (ASIA…) credentials are safer.")
			}
			fmt.Fprintln(out, "Next: pathsight scan")
			return nil
		},
	}
	cmd.Flags().StringVar(&name, "name", "", "a friendly name for the account")
	cmd.Flags().StringVar(&file, "file", "", "read the credentials from this file instead of the terminal")
	cmd.Flags().StringVar(&forget, "forget", "", "remove the pasted credentials for this account ID")
	return cmd
}

func newStatusCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show the AWS sign-in and saved accounts",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			e, err := newEnv()
			if err != nil {
				return err
			}
			st, err := auth.LoadState(e.paths)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if st.SSO.StartURL == "" {
				fmt.Fprintln(out, "SSO:      not set up (pathsight login)")
			} else {
				s := e.auth.Check(st.SSO)
				fmt.Fprintf(out, "SSO:      %s (%s) %s\n", st.SSO.StartURL, st.SSO.Region, s.State)
			}
			fmt.Fprintf(out, "Accounts: %d saved in %s\n", len(st.Accounts), e.paths.Home)
			return nil
		},
	}
}

func newLogoutCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "logout",
		Short: "Remove the cached SSO sign-in",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			e, err := newEnv()
			if err != nil {
				return err
			}
			if err := e.auth.Logout(); err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), "Signed out. Saved scans are kept.")
			return nil
		},
	}
}

func newAccountsCommand() *cobra.Command {
	var skip, include []string
	cmd := &cobra.Command{
		Use:   "accounts",
		Short: "List the accounts PathSight can scan, and choose which to skip",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			e, err := newEnv()
			if err != nil {
				return err
			}
			st, err := auth.LoadState(e.paths)
			if err != nil {
				return err
			}
			set := func(ids []string, skipped bool) error {
				for _, id := range ids {
					a := st.Account(id)
					if a == nil {
						return fmt.Errorf("unknown account %s", id)
					}
					a.Skip = skipped
				}
				return nil
			}
			if err := set(skip, true); err != nil {
				return err
			}
			if err := set(include, false); err != nil {
				return err
			}
			if len(skip)+len(include) > 0 {
				if err := auth.SaveState(e.paths, st); err != nil {
					return err
				}
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "ID\tNAME\tROLE\tSCAN")
			for _, a := range st.Accounts {
				scan := "yes"
				if a.Skip {
					scan = "skipped"
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", a.ID, a.Name, a.Role, scan)
			}
			return tw.Flush()
		},
	}
	cmd.Flags().StringSliceVar(&skip, "skip", nil, "account IDs to leave out of scans")
	cmd.Flags().StringSliceVar(&include, "include", nil, "account IDs to scan again")
	return cmd
}
