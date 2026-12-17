// Command pathsight is the PathSight CLI, API server and local web UI.
package main

import (
	"errors"
	"os"

	"github.com/magnuscloud/pathsight/internal/cli"
)

func main() {
	if err := cli.NewRootCommand().Execute(); err != nil {
		// serve exits with appctl.RestartCode to finish an update.
		var ee *cli.ExitError
		if errors.As(err, &ee) {
			os.Exit(ee.Code)
		}
		os.Exit(1)
	}
}
