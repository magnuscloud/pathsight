package cli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/magnuscloud/pathsight/internal/api"
	"github.com/magnuscloud/pathsight/internal/appctl"
	"github.com/magnuscloud/pathsight/internal/auth"
	"github.com/magnuscloud/pathsight/internal/demo"
	"github.com/magnuscloud/pathsight/internal/model"
	"github.com/magnuscloud/pathsight/internal/runscan"
	"github.com/magnuscloud/pathsight/internal/setup"
	"github.com/magnuscloud/pathsight/internal/snapshot"
	"github.com/magnuscloud/pathsight/internal/version"
	"github.com/magnuscloud/pathsight/web"
)

const defaultAddr = "127.0.0.1:9200"

// source serves the demo estate or saved scans.
type source struct {
	paths auth.Paths
	store snapshot.Store
	demo  *model.Estate // non-nil in demo mode
	// earlier is the demo's scan of a week before, so Reports can compare.
	earlier *model.Estate
}

func (s source) Estate(id string) (*model.Estate, string, error) {
	var e *model.Estate
	var err error
	switch {
	case s.demo != nil && id == demo.EarlierID && s.earlier != nil:
		e = s.earlier
	case s.demo != nil:
		e, id = s.demo, "demo"
	case id == "":
		e, id, err = s.latest()
	case strings.Contains(id, "+"):
		e, err = s.combined(strings.Split(id, "+"))
	default:
		e, err = s.store.Load(id)
	}
	if err != nil {
		return nil, id, err
	}
	// Stage overrides set in the UI or the client file apply at once, without a new scan.
	out := *e
	out.Accounts = append([]model.Account(nil), e.Accounts...)
	if st, err := auth.LoadState(s.paths); err == nil {
		model.AssignStages(&out, runscan.Stages(st, auth.LoadWayfinder()))
	}
	// A client file's allowlist limits every screen, including scans taken before it was added.
	if h := auth.LoadWayfinder(); h != nil && len(h.Allowed) > 0 {
		return model.Filter{Accounts: h.Allowed}.Apply(&out), id, nil
	}
	return &out, id, nil
}

// latest is the newest scan, or, when there are both AWS and Azure scans, the
// newest of each joined into one estate so paths can be traced across them.
func (s source) latest() (*model.Estate, string, error) {
	each, err := s.store.LatestEach()
	if err != nil {
		return nil, "", err
	}
	var aws, azure *snapshot.Info
	for i := range each {
		switch each[i].Provider {
		case model.ProviderAWS:
			aws = &each[i]
		case model.ProviderAzure:
			azure = &each[i]
		}
	}
	if aws == nil || azure == nil || each[0].Provider == model.ProviderMulti {
		return s.store.Latest()
	}
	ids := []string{aws.ID, azure.ID}
	e, err := s.combined(ids)
	return e, strings.Join(ids, "+"), err
}

// combined loads saved scans and joins them.
func (s source) combined(ids []string) (*model.Estate, error) {
	var out *model.Estate
	for _, id := range ids {
		e, err := s.store.Load(id)
		if err != nil {
			return nil, err
		}
		if out == nil {
			out = e
		} else {
			out = model.Combine(out, e)
		}
	}
	if out == nil {
		return nil, snapshot.ErrNotFound
	}
	return out, nil
}

func (s source) Scans() ([]snapshot.Info, error) {
	if s.demo != nil {
		list := []snapshot.Info{{ID: "demo", Name: s.demo.Name, ScannedAt: s.demo.ScannedAt, Accounts: len(s.demo.Accounts), Skipped: len(s.demo.Skipped), Demo: true, Provider: s.demo.Provider}}
		if s.earlier != nil {
			list = append(list, snapshot.Info{ID: demo.EarlierID, Name: s.earlier.Name, ScannedAt: s.earlier.ScannedAt, Accounts: len(s.earlier.Accounts), Skipped: len(s.earlier.Skipped), Demo: true, Provider: s.earlier.Provider})
		}
		return list, nil
	}
	return s.store.List()
}

// demoAzure selects the Azure demo estate (set by --azure); demoBoth the AWS
// and Azure demos joined (set by --both).
var demoAzure, demoBoth bool

func newServeCommand() *cobra.Command {
	var addr string
	var useDemo, noOpen, verbose, redactAll bool
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Run the read-only API and web UI on this machine",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return serve(cmd, addr, useDemo, noOpen, verbose, redactAll)
		},
	}
	cmd.Flags().BoolVar(&redactAll, "redact", false, "always redact account IDs, ARNs, IPs, CIDRs and names in what the UI shows")
	cmd.Flags().StringVar(&addr, "addr", defaultAddr, "address to listen on (loopback only)")
	cmd.Flags().BoolVar(&useDemo, "demo", false, "serve the built-in demo estate; no AWS access needed")
	cmd.Flags().BoolVar(&demoAzure, "azure", false, "with --demo: use the Azure demo estate")
	cmd.Flags().BoolVar(&demoBoth, "both", false, "with --demo: use the AWS and Azure demo estates together")
	cmd.Flags().BoolVar(&noOpen, "no-open", false, "do not open the browser")
	cmd.Flags().BoolVar(&verbose, "verbose", false, "log every API request")
	return cmd
}

func newDemoCommand() *cobra.Command {
	var addr string
	var noOpen, redactAll bool
	cmd := &cobra.Command{
		Use:   "demo",
		Short: "Serve the demo hub-and-spoke estate (same as serve --demo)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return serve(cmd, addr, true, noOpen, false, redactAll)
		},
	}
	cmd.Flags().BoolVar(&redactAll, "redact", false, "always redact identifying values")
	cmd.Flags().BoolVar(&demoAzure, "azure", false, "use the Azure demo estate")
	cmd.Flags().BoolVar(&demoBoth, "both", false, "use the AWS and Azure demo estates together, to trace paths across clouds")
	cmd.Flags().StringVar(&addr, "addr", defaultAddr, "address to listen on")
	cmd.Flags().BoolVar(&noOpen, "no-open", false, "do not open the browser")
	return cmd
}

func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func serve(cmd *cobra.Command, addr string, useDemo, noOpen, verbose, redactAll bool) error {
	// Topology data is sensitive: refuse to listen beyond this machine.
	if !isLoopbackAddr(addr) {
		return fmt.Errorf("refusing to listen on %q: PathSight serves network topology and only listens on loopback (127.0.0.1, ::1 or localhost)", addr)
	}
	level := slog.LevelWarn
	if verbose {
		level = slog.LevelInfo
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	paths, err := auth.DefaultPaths()
	if err != nil {
		return err
	}
	src := source{paths: paths, store: snapshot.NewStore(paths)}
	if useDemo {
		src.demo = demo.Estate()
		switch {
		case demoBoth:
			src.demo = demo.Combined()
		case demoAzure:
			src.demo = demo.AzureEstate()
		}
		src.earlier = demo.Earlier(src.demo)
	}
	srv := api.New(src, web.FS(), log, useDemo)
	srv.Redact = redactAll
	if !useDemo {
		mgr, err := setup.New(paths)
		if err != nil {
			return err
		}
		srv.Setup = mgr.Handler()
	}

	ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// Quit and Update in the UI (see package appctl). serve only ever
	// listens on loopback (checked above).
	ctrl := appctl.FromEnv(version.Build(), true)
	srv.App = ctrl.Handler()
	go ctrl.CheckEvery(ctx, 8*time.Second, 6*time.Hour)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	hs := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}
	url := "http://" + ln.Addr().String()
	out := cmd.OutOrStdout()
	if useDemo {
		fmt.Fprintln(out, demoBanner(demoAzure, demoBoth))
	}
	fmt.Fprintf(out, "PathSight is running at %s (read-only; Ctrl+C to stop)\n", url)
	if !noOpen {
		openBrowser(url)
	}
	errc := make(chan error, 1)
	go func() { errc <- hs.Serve(ln) }()
	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
		return shutdown(hs)
	case code := <-ctrl.Exit():
		// Quit (0) or Update (RestartCode): stop serving, then exit with the
		// code the pathsight.cjs launcher reads.
		if code == 0 {
			fmt.Fprintln(out, "PathSight is quitting.")
			return shutdown(hs)
		}
		fmt.Fprintln(os.Stderr, "PathSight is restarting to finish the update.")
		_ = shutdown(hs)
		cmd.SilenceErrors = true
		cmd.Root().SilenceErrors = true
		return &ExitError{Code: code}
	}
	return nil
}

func shutdown(hs *http.Server) error {
	sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return hs.Shutdown(sctx)
}

// ExitError ends the program with Code (see cmd/pathsight).
type ExitError struct{ Code int }

func (e *ExitError) Error() string { return fmt.Sprintf("exit code %d", e.Code) }

// demoBanner is the line printed when a demo estate is served. The demo never
// calls a cloud, so it names the cloud that the chosen demo stands in for.
func demoBanner(azure, both bool) string {
	if both {
		return "PathSight AWS and Azure demo estate (no AWS or Azure calls are made)"
	}
	if azure {
		return "PathSight Azure demo estate (no Azure calls are made)"
	}
	return "PathSight demo estate (no AWS calls are made)"
}
