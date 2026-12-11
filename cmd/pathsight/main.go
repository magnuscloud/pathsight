// Command pathsight is the PathSight CLI, API server and local web UI.
package main

import (
	"os"

	"github.com/magnuscloud/pathsight/internal/cli"
)

func main() {
	if err := cli.NewRootCommand().Execute(); err != nil {
		os.Exit(1)
	}
}
