// Package cli is the pathsight command line.
package cli

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"

	"github.com/spf13/cobra"

	"github.com/magnuscloud/pathsight/internal/version"
)

// NewRootCommand builds the pathsight command tree.
func NewRootCommand() *cobra.Command {
	root := &cobra.Command{
		Use:   "pathsight",
		Short: "PathSight – Network & DNS Intelligence for AWS hub-and-spoke estates",
		Long: `PathSight maps how traffic and DNS queries flow between the accounts of an
AWS hub-and-spoke estate and on-prem, from configuration alone.

It is strictly read-only: it only makes Describe, List and Get calls, and its
API rejects everything but GET. Paths are "calculated" from saved routes; the
tool never sends a packet.

  pathsight demo                  # try it on a built-in demo estate
  pathsight login --start-url https://my-org.awsapps.com/start --region eu-west-1
  pathsight scan                  # read every account and region into a snapshot
  pathsight serve                 # open the local web UI on http://127.0.0.1:9200`,
		Version:       version.Build(),
		SilenceUsage:  true,
		SilenceErrors: false,
	}
	root.SetVersionTemplate("pathsight {{.Version}}\n")
	root.AddCommand(newVersionCommand(), newServeCommand(), newDemoCommand(), newLoginCommand(), newSTSCommand(),
		newStatusCommand(), newLogoutCommand(), newAccountsCommand(), newScanCommand(), newScansCommand(), newCacheCommand(), newDiagnosticsCommand())
	return root
}

func newVersionCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the version",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, _ []string) {
			// The first word after "pathsight" is the build; Update reads it to
			// check a new build starts (see internal/appctl).
			fmt.Fprintf(cmd.OutOrStdout(), "pathsight %s (built %s)\n", version.Build(), version.Date)
		},
	}
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch {
	case runtime.GOOS == "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case runtime.GOOS == "darwin":
		cmd = exec.Command("open", url)
	case os.Getenv("WSL_DISTRO_NAME") != "":
		cmd = exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "Start-Process $env:PATHSIGHT_URL")
		cmd.Env = append(os.Environ(), "PATHSIGHT_URL="+url, "WSLENV=PATHSIGHT_URL:"+os.Getenv("WSLENV"))
	default:
		cmd = exec.Command("xdg-open", url)
	}
	if err := cmd.Start(); err == nil {
		go func() { _ = cmd.Wait() }()
	}
}
