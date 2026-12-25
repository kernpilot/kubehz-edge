// Command space-ingress-render runs beside Caddy in the proxy pod of a Space.
// It reads mounted routes and certificates and updates Caddy through its
// local admin socket. With --print-startup it prints the initial Caddy
// configuration and exits.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/kernpilot/kubehz-edge/spaceingress/caddycfg"
	"github.com/kernpilot/kubehz-edge/spaceingress/sidecar"
)

func main() {
	l := caddycfg.DefaultLayout()
	space := flag.String("space", "", "the name of the Space; a route document of another Space is refused")
	routesFile := flag.String("routes-file", filepath.Join(sidecar.DefaultConfigDir, sidecar.RoutesKey), "the route document in the mounted config Secret")
	certsDir := flag.String("certs-dir", sidecar.DefaultCertsDir, "the mounted certificate Secret")
	stageDir := flag.String("stage-dir", caddycfg.DefaultStageDir, "the folder that the sidecar and Caddy share for the certificates of a config")
	serviceCIDRs := flag.String("service-cidr", "", "the Service address ranges of the shard, comma-separated; a route to another address is dropped")
	statusFile := flag.String("status-file", sidecar.DefaultStatusFile, "the status file; empty for none")
	flag.StringVar(&l.AdminSocket, "admin-socket", l.AdminSocket, "the admin socket of Caddy")
	incarnation := flag.String("incarnation", caddycfg.DefaultIncarnation, "the file in which the start command of the Caddy container writes the key of the process")
	flag.StringVar(&l.StorageRoot, "storage-root", l.StorageRoot, "the storage folder of Caddy")
	flag.IntVar(&l.HTTPPort, "http-port", l.HTTPPort, "the HTTP port of Caddy")
	flag.IntVar(&l.HTTPSPort, "https-port", l.HTTPSPort, "the HTTPS port of Caddy")
	healthAddr := flag.String("health-addr", fmt.Sprintf(":%d", sidecar.DefaultHealthPort), "the listener for /healthz, /readyz and /caddy-livez (the liveness probe of the Caddy container)")
	restartAfter := flag.Duration("restart-after", sidecar.DefaultRestartAfter, "how long a change of the Caddy config can stay not confirmed before /caddy-livez fails")
	poll := flag.Duration("poll", sidecar.DefaultPoll, "the interval of the input check")
	printStartup := flag.Bool("print-startup", false, "print the startup config of Caddy and exit")
	flag.Parse()

	if *printStartup {
		cfg, err := caddycfg.Startup(l)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		_, _ = os.Stdout.Write(cfg)
		return
	}

	// A file that the sidecar makes without an explicit mode is private to
	// it. The staged files, the stage folders and the status file set their
	// modes themselves.
	syscall.Umask(0o077)
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	var cidrs []netip.Prefix
	for _, c := range strings.Split(*serviceCIDRs, ",") {
		if c = strings.TrimSpace(c); c == "" {
			continue
		}
		p, err := netip.ParsePrefix(c)
		if err != nil {
			log.Error("the Service address range is not valid", "range", c, "err", err)
			os.Exit(2)
		}
		cidrs = append(cidrs, p)
	}
	if err := caddycfg.CheckLayoutPath(*incarnation); err != nil {
		log.Error("the incarnation file is not valid", "err", err)
		os.Exit(2)
	}
	sc, err := sidecar.New(sidecar.Config{
		Space:        *space,
		RoutesFile:   *routesFile,
		CertsDir:     *certsDir,
		StageDir:     *stageDir,
		StatusFile:   *statusFile,
		ServiceCIDRs: cidrs,
		Layout:       l,
		Poll:         *poll,
		RestartAfter: *restartAfter,
		Logf: func(format string, args ...any) {
			log.Info(fmt.Sprintf(format, args...))
		},
	}, sidecar.NewAdmin(l.AdminSocket, *incarnation))
	if err != nil {
		log.Error("the setup is not valid", "err", err)
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	srv := &http.Server{
		Addr:              *healthAddr,
		Handler:           sc.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	done := make(chan struct{})
	go func() {
		sc.Run(ctx)
		close(done)
	}()
	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			log.Error("the health listener failed", "err", err)
			stop()
			<-done
			os.Exit(1)
		}
	}
	<-done
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(sctx)
}
