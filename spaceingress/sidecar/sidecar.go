// Package sidecar is the render sidecar of the Space's proxy pod. It reads
// the route document and the certificate Secret from their volumes, builds
// the Caddy config with package caddycfg, and loads it through Caddy's admin
// socket. It retries a refused load with a backoff, also when no input
// changes. It reports Ready only when Caddy runs the config of the mounted
// inputs and serves the mounted certificate of each host.
//
// A fault never leaves Caddy on a config that the inputs no longer allow:
// the sidecar then loads the minimal config (the challenge responder and
// 404). If Caddy refuses that too, the sidecar stops Caddy, and the
// container restarts on its startup config. Two clocks make /caddy-livez
// fail, and the liveness probe of the Caddy container reads that path, so
// the kubelet restarts Caddy on its startup config, which has no route:
//
//   - The change clock runs while Caddy can run a full config that the
//     mounted inputs do not allow, or a config that the sidecar does not
//     know. A load counts from before its request. An input watch that
//     runs apart from the loop starts the clock, at the first time that
//     the sidecar saw the new inputs, so a slow admin call does not delay
//     it. The end of the validity period of a certificate counts as an
//     input change.
//   - The startup window runs while a Caddy process stays on its startup
//     config and the sidecar gets no answer to its loads. A new process
//     gets a new window, and a retry does not move it.
//
// The key of a Caddy process is a random key that the start command of its
// container writes before Caddy starts (caddycfg.StartCommand). The kubelet
// starts the container again only after the old one exited, so a new key is
// a new process, also before it listens on the admin socket. The admin
// client sends a request only to the process of the key that the step saw,
// so a new process has no request of the sidecar: it runs its startup
// config.
//
// The package uses only the standard library and the spaceingress
// packages: it runs on the tenant's nodes.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/kernpilot/kubehz-edge/spaceingress/caddycfg"
	"github.com/kernpilot/kubehz-edge/spaceingress/routes"
)

// Config is the setup of the sidecar.
type Config struct {
	// Space is the Space of the pod. A document of another Space is refused.
	Space string
	// RoutesFile is the route document in the mounted config Secret.
	RoutesFile string
	// CertsDir is the mounted certificate Secret.
	CertsDir string
	// StageDir is a folder that Caddy mounts at the same path. The sidecar
	// writes the certificates of each config into a new subfolder of it,
	// so a config and its certificates change together.
	StageDir string
	// StatusFile gets the state of each host (JSON). Empty: no file.
	StatusFile string
	// ServiceCIDRs are the Service address ranges of the shard. A route
	// with a backend outside them is dropped. At least one is necessary.
	ServiceCIDRs []netip.Prefix
	Layout       caddycfg.Layout
	// Poll is the interval of the loop and of the input watch.
	Poll time.Duration
	// MaxBackoff is the longest wait between two refused loads.
	MaxBackoff time.Duration
	// TLSCheckEvery is the interval at which the sidecar checks again the
	// certificates that Caddy served before. A certificate that Caddy did
	// not serve yet is checked at each poll.
	TLSCheckEvery time.Duration
	// TLSAddr is the HTTPS listener for the served-certificate check.
	// Empty: the loopback address with the HTTPS port of Layout.
	TLSAddr string
	// RestartAfter is how long the change clock or the startup window can
	// run before /caddy-livez fails.
	RestartAfter time.Duration
	// Logf gets one line per state change. Nil: no log.
	Logf func(format string, args ...any)
}

// RoutesKey is the key of the route document in the config Secret
// kubehz-ingress-config.
const RoutesKey = "routes.json"

// The rest of the pod layout (caddycfg has the paths that Caddy uses too).
// The operator mounts the volumes at these paths and gives the same values
// to the flags of the binary, so the pod and the binary use one source.
const (
	// DefaultConfigDir is the mount of the config Secret.
	DefaultConfigDir = "/run/kubehz/config"
	// DefaultCertsDir is the mount of the certificate Secret.
	DefaultCertsDir = "/run/kubehz/certs"
	// DefaultStatusDir is the folder of the status file, a volume of the
	// sidecar only.
	DefaultStatusDir  = "/run/kubehz/status"
	DefaultStatusFile = DefaultStatusDir + "/status.json"
	// DefaultHealthPort is the port of /healthz, /readyz and /caddy-livez.
	DefaultHealthPort = 9180
)

// Defaults of Config.
const (
	DefaultPoll          = 2 * time.Second
	DefaultMaxBackoff    = 5 * time.Minute
	DefaultTLSCheckEvery = 30 * time.Second
	DefaultRestartAfter  = 20 * time.Second
	firstBackoff         = time.Second
	stageTempPrefix      = ".stage-"
	// tlsCheckTimeout is the limit of one round of TLS checks, for all
	// hosts together: the checks run at the same time.
	tlsCheckTimeout = 2 * time.Second
	// reloadAfter is how long Caddy can serve another leaf than a staged
	// certificate before the sidecar loads the config once more.
	reloadAfter = 30 * time.Second
	// stagedFileMode is the mode of a staged certificate file, and
	// stageFolderMode the mode of a stage folder (with the set-group-ID
	// bit of StageDir). Caddy reads them through the group of the volume.
	stagedFileMode  os.FileMode = 0o640
	stageFolderMode os.FileMode = 0o750
)

// Probe holds the timing fields of a probe of the Caddy container, in the
// units of a pod spec (corev1.Probe).
type Probe struct {
	InitialDelaySeconds           int32
	PeriodSeconds                 int32
	TimeoutSeconds                int32
	FailureThreshold              int32
	TerminationGracePeriodSeconds int32
}

// CaddyStartupProbe is the startup probe of the Caddy container: a TCP
// connect to the HTTP port of the layout (Layout.HTTPPort). Caddy listens
// there only after the start command wrote its key. While the startup
// probe fails, the kubelet runs no liveness probe. So a new container
// whose start command is slow is not judged by /caddy-livez while the
// incarnation file still has the key of the old process: /caddy-livez
// judges that key by the clocks of the old process. A container start has
// 120 s until Caddy listens.
func CaddyStartupProbe() Probe {
	return Probe{PeriodSeconds: 2, TimeoutSeconds: 1, FailureThreshold: 60}
}

// CaddyLivenessProbe is the liveness probe of the Caddy container: an HTTP
// GET of /caddy-livez on the health port of the sidecar. From a necessary
// change to the end of the process it takes at most a poll, RestartAfter,
// two failures and the grace period: about 37 s with the defaults.
func CaddyLivenessProbe() Probe {
	return Probe{InitialDelaySeconds: 5, PeriodSeconds: 5, TimeoutSeconds: 1, FailureThreshold: 2, TerminationGracePeriodSeconds: 5}
}

// reasonInputsChanged is the reason of a status that the input watch ends.
const reasonInputsChanged = "the mounted inputs changed, or a certificate reached a limit of its validity period; the sidecar builds the config again"

// maxUnsure is the most loads of unsure that the sidecar tracks. With more,
// it does not know what Caddy can run.
const maxUnsure = 8

var stageRE = regexp.MustCompile(`^certs-[0-9a-f]{16}$`)

// zeroDigest names the placeholder config, whose digest names a config.
var zeroDigest = strings.Repeat("0", 64)

// ConfigKind is the kind of config that Caddy runs.
type ConfigKind string

// The config kinds of the status.
const (
	ConfigNone    ConfigKind = "None"
	ConfigFull    ConfigKind = "Full"
	ConfigMinimal ConfigKind = "Minimal"
)

// TLSState is the HTTPS state of one host of the document.
type TLSState string

// The TLS states of the status. Pending: the Secret has no certificate for
// the host yet (the edge shows the host as ordering). Invalid: the Secret
// has a file for the host that the sidecar cannot use, or a certificate
// outside its validity period. Loading: Caddy does not serve the
// certificate of the Secret yet. Serving: a TLS handshake gets the
// certificate of the Secret.
const (
	TLSPending TLSState = "Pending"
	TLSInvalid TLSState = "Invalid"
	TLSLoading TLSState = "Loading"
	TLSServing TLSState = "Serving"
)

// HostStatus is the state of one host.
type HostStatus struct {
	Host     string   `json:"host"`
	TLS      TLSState `json:"tls"`
	Serial   string   `json:"serial,omitempty"`
	NotAfter string   `json:"notAfter,omitempty"`
	Message  string   `json:"message,omitempty"`
}

// Status is the state that the sidecar reports.
type Status struct {
	Space                 string     `json:"space"`
	RoutesGeneration      int64      `json:"routesGeneration"`
	CertGeneration        int64      `json:"certGeneration"`
	AppliedGeneration     int64      `json:"appliedGeneration"`
	AppliedCertGeneration int64      `json:"appliedCertGeneration"`
	Config                ConfigKind `json:"config"`
	Ready                 bool       `json:"ready"`
	Reason                string     `json:"reason,omitempty"`
	// ReadyUntil is the end of a Ready status. /readyz answers 503 after
	// it, also when the loop does not run.
	ReadyUntil time.Time `json:"readyUntil,omitzero"`
	// RestartWanted: the change clock or the startup window ran for
	// RestartAfter, so /caddy-livez fails.
	RestartWanted bool             `json:"restartWanted,omitempty"`
	Hosts         []HostStatus     `json:"hosts"`
	Dropped       []routes.Dropped `json:"dropped"`
	Updated       string           `json:"updated"`
}

// admin is the part of Admin that the loop uses.
type admin interface {
	Load(ctx context.Context, cfg []byte) error
	Stop(ctx context.Context) error
	HasID(ctx context.Context, id string) (bool, error)
}

// servedAt is the leaf that a handshake got for a host, and when.
type servedAt struct {
	sum [32]byte
	at  time.Time
}

// pendingLoad is a load that got no answer. Caddy can run its config, or
// the config that it ran before.
type pendingLoad struct {
	marker       string
	kind         ConfigKind
	gen, certGen int64
	stageName    string
	// forced: a load of the config that Caddy runs, so that it reads the
	// certificate files again. The marker does not show that Caddy read
	// them, so only an answer confirms a forced load.
	forced bool
	// fallbackReason is set for the minimal config that replaces a refused
	// full config. The full config is tried again after the backoff.
	fallbackReason string
	// waiting counts, for an unsure load, the loads of its config that got
	// no answer and that Caddy can still take.
	waiting int
}

// Sidecar runs the render loop.
type Sidecar struct {
	cfg   Config
	admin admin
	now   func() time.Time
	// served returns the SHA-256 of the leaf certificate that addr serves
	// for the server name host.
	served func(ctx context.Context, addr, host string) ([32]byte, error)
	// instance reads the key of the Caddy process (readIncarnation): a
	// key, errNoKeyFile when no Caddy container started yet, or another
	// error when the read failed. A new key is a new process, which starts
	// on its startup config.
	instance func() (string, error)
	// readSig reads the signature of the input volumes.
	readSig func() string
	// sigMu makes the reads of the signature go one at a time, so the
	// order of their sequence numbers is the order of the reads.
	sigMu sync.Mutex
	// tlsTimeout is the limit of one round of TLS checks.
	tlsTimeout time.Duration

	// mu protects the fields up to fileMu. The health handler and the
	// input watch read them. No call that can block runs under mu.
	mu     sync.Mutex
	status Status
	// changeSince: the change clock. It runs while Caddy can run a full
	// config that the mounted inputs do not allow, or an unknown config.
	changeSince time.Time
	// startupSince: the startup window of the Caddy process.
	startupSince time.Time
	// mayServe: Caddy can run a full config (or an unknown one), so an
	// input change starts the change clock.
	mayServe bool
	// planSig is the signature of the input volumes that the last step
	// read before its plan. nextSig is the signature that the running step
	// read, until its plan replaces the last one.
	planSig, nextSig string
	// staleSince is the first time of a read after the last plan that gave
	// other inputs than planSig, and nextStale the same for nextSig. More
	// changes do not move it, and a read of the inputs of the plan ends
	// it. planBoundary is the first time at which a certificate of the
	// last plan leaves or enters its validity period (zero: none).
	staleSince, nextStale, planBoundary time.Time
	// seenKey is the process key that the last step saw.
	seenKey string
	lastLog string

	// fileMu makes the writes of the status file go one at a time.
	fileMu sync.Mutex

	// The state of the loop. Only the goroutine of Run uses it.
	wantMarker     string
	appliedMarker  string
	appliedKind    ConfigKind
	appliedGen     int64
	appliedCertGen int64
	// confirmedAt is the time of the last answer that showed that Caddy
	// runs the applied config.
	confirmedAt time.Time
	// onStartup: Caddy confirmed its startup config, and no load changed
	// it since then.
	onStartup   bool
	instanceKey string
	// noProcess: a step saw no key before the first key. So no Caddy
	// container had started then, and the first key is a new process.
	noProcess bool
	// pending is a load that has no answer yet. It counts as a config that
	// Caddy can run from before its request.
	pending *pendingLoad
	// unsure are loads without answer that Caddy did not run when the
	// sidecar asked. Caddy can still take such a load later, so they count
	// as configs that Caddy can run until a new process starts.
	unsure []*pendingLoad
	// forceLoad: load the applied config once more, so that Caddy reads
	// the stage folder again.
	forceLoad    bool
	failures     int
	lastError    string
	nextTry      time.Time
	lastTLSCheck time.Time
	serving      map[string]servedAt
	// stopWanted: the sidecar asked Caddy to stop, and the stop is not
	// confirmed. Caddy can still run the applied config.
	stopWanted bool
	// mismatchSince: since then, Caddy serves another leaf than a staged
	// certificate. reloadedFor is the config of the last forced load.
	mismatchSince time.Time
	reloadedFor   string
}

// New returns a sidecar that talks to Caddy through a. The key of the
// Caddy process comes from the incarnation file of a.
func New(cfg Config, a *Admin) (*Sidecar, error) {
	s, err := newSidecar(cfg, a)
	if err != nil {
		return nil, err
	}
	s.instance = a.readKey
	return s, nil
}

func newSidecar(cfg Config, a admin) (*Sidecar, error) {
	if err := routes.CheckSpace(cfg.Space); err != nil {
		return nil, err
	}
	if cfg.RoutesFile == "" || cfg.CertsDir == "" || cfg.StageDir == "" {
		return nil, errors.New("the routes file, the certificate folder and the stage folder are necessary")
	}
	if err := cfg.Layout.Check(); err != nil {
		return nil, err
	}
	if err := caddycfg.CheckLayoutPath(cfg.StageDir); err != nil {
		return nil, fmt.Errorf("the stage folder: %w", err)
	}
	if len(cfg.StageDir) > caddycfg.MaxLayoutPath-len("/"+caddycfg.StageFolderName(zeroDigest)) {
		return nil, fmt.Errorf("the stage folder %q is too long", cfg.StageDir)
	}
	if len(cfg.ServiceCIDRs) == 0 {
		return nil, errors.New("at least one Service address range is necessary")
	}
	for _, p := range cfg.ServiceCIDRs {
		if !p.IsValid() || p != p.Masked() {
			return nil, fmt.Errorf("the Service address range %s is not a valid network prefix", p)
		}
	}
	if cfg.Poll <= 0 {
		cfg.Poll = DefaultPoll
	}
	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = DefaultMaxBackoff
	}
	if cfg.TLSCheckEvery <= 0 {
		cfg.TLSCheckEvery = DefaultTLSCheckEvery
	}
	if cfg.RestartAfter <= 0 {
		cfg.RestartAfter = DefaultRestartAfter
	}
	if cfg.TLSAddr == "" {
		cfg.TLSAddr = net.JoinHostPort("127.0.0.1", strconv.Itoa(cfg.Layout.HTTPSPort))
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	return &Sidecar{
		cfg:         cfg,
		admin:       a,
		now:         time.Now,
		served:      servedLeaf,
		instance:    func() (string, error) { return "", errors.New("the sidecar has no incarnation file") },
		readSig:     func() string { return inputSignature(filepath.Dir(cfg.RoutesFile), cfg.CertsDir) },
		tlsTimeout:  tlsCheckTimeout,
		appliedKind: ConfigNone,
		// The sidecar does not know Caddy's config before its first
		// answer.
		mayServe: true,
		serving:  map[string]servedAt{},
		status: Status{
			Space:   cfg.Space,
			Config:  ConfigNone,
			Reason:  "the sidecar has not loaded a config yet",
			Hosts:   []HostStatus{},
			Dropped: []routes.Dropped{},
		},
	}, nil
}

// Status returns a copy of the last status.
func (s *Sidecar) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.status
	st.Hosts = append([]HostStatus{}, st.Hosts...)
	st.Dropped = append([]routes.Dropped{}, st.Dropped...)
	return st
}

// Ready reports whether the last status is Ready, now is before its end,
// and the plan of that status is not stale: the input watch saw no change
// since the plan, and no certificate of the plan reached a limit of its
// validity period.
func (s *Sidecar) Ready(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status.Ready && now.Before(s.status.ReadyUntil) && s.changeAtLocked(now).IsZero()
}

// changeAtLocked returns the first time at which the plan of the last step
// became stale: the first read after the plan that gave other inputs (in
// one run of reads with other inputs), or the validity limit of a
// certificate of the plan. Zero: the plan is not
// stale at now.
func (s *Sidecar) changeAtLocked(now time.Time) time.Time {
	at := s.staleSince
	if b := s.planBoundary; !b.IsZero() && !now.Before(b) && (at.IsZero() || b.Before(at)) {
		at = b
	}
	return at
}

// RestartWanted reports whether Caddy must restart: the change clock or
// the startup window ran for RestartAfter.
func (s *Sidecar) RestartWanted(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.restartWantedLocked(now)
}

func (s *Sidecar) restartWantedLocked(now time.Time) bool {
	late := func(since time.Time) bool { return !since.IsZero() && now.Sub(since) >= s.cfg.RestartAfter }
	return late(s.changeSince) || late(s.startupSince)
}

// setWindow sets the start of the startup window. Zero ends the window.
func (s *Sidecar) setWindow(since time.Time) {
	s.mu.Lock()
	s.startupSince = since
	s.mu.Unlock()
}

// Run runs the loop and the input watch until ctx ends.
func (s *Sidecar) Run(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()
	wg.Go(func() { s.watch(ctx) })
	t := time.NewTicker(s.cfg.Poll)
	defer t.Stop()
	for {
		s.Step(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// watch checks the input volumes at each poll, apart from the loop: a step
// can wait for an admin call, and the watch does not.
func (s *Sidecar) watch(ctx context.Context) {
	t := time.NewTicker(s.cfg.Poll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		s.checkInputs(s.now())
	}
}

// readSignature reads the signature of the input volumes, and records the
// read at seen (the time before the read) before the next read starts. The
// reads go one at a time, so the records are in the order of the reads, and
// no record is lost. A read counts against the last plan. With next (the
// read of a step), the signature is also the base of the next plan from this
// read on: each later read counts against it. Else the read also counts
// against the base of the running step.
func (s *Sidecar) readSignature(next bool, seen time.Time) string {
	s.sigMu.Lock()
	defer s.sigMu.Unlock()
	sig := s.readSig()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.staleSince = staleAfter(s.planSig, s.staleSince, sig, seen)
	if next {
		s.nextSig, s.nextStale = sig, time.Time{}
	} else {
		s.nextStale = staleAfter(s.nextSig, s.nextStale, sig, seen)
	}
	return sig
}

// staleAfter returns the first time at which the inputs changed away from
// base, after a read at at that gave sig. since is that time before the
// read. More changes do not move it, and a read that gives base again ends
// it.
func staleAfter(base string, since time.Time, sig string, at time.Time) time.Time {
	switch {
	case base == "" || sig == base:
		return time.Time{}
	case since.IsZero():
		return at
	}
	return since
}

// checkInputs is one check of the input watch. When the inputs changed
// after the last plan, or a certificate of the plan reached a limit of its
// validity period, Ready ends at once, and the change clock starts if
// Caddy can run a full config. The clock starts at the first time of the
// change, also when Caddy could not run a full config then and can now.
// The loop then builds the new config. seen is the time before the read:
// the read records a change at that time. The checks of the validity
// limits, of the plan and of the status use the time after the read, so a
// limit that passes during the read counts.
func (s *Sidecar) checkInputs(seen time.Time) {
	s.readSignature(false, seen)
	s.judgeInputs(seen)
}

// judgeInputs is the part of a check of the input watch after its read,
// which is recorded already.
func (s *Sidecar) judgeInputs(seen time.Time) {
	s.mu.Lock()
	now := s.now()
	if now.Before(seen) {
		now = seen
	}
	changed := s.noteChangeLocked(now)
	withdrawn := changed && s.status.Ready
	expired := expireHosts(s.status.Hosts, now)
	line := ""
	if withdrawn {
		s.status.Ready = false
		s.status.ReadyUntil = time.Time{}
		s.status.Reason = reasonInputsChanged
		s.status.RestartWanted = s.restartWantedLocked(now)
	}
	if withdrawn || expired {
		s.status.Updated = now.UTC().Format(time.RFC3339)
		line = s.logLineLocked()
	}
	s.mu.Unlock()
	if line != "" {
		s.logf("%s", line)
	}
	if withdrawn || expired {
		s.writeStatusFile()
	}
}

// noteChangeLocked starts the change clock at the time at which the plan
// became stale, when Caddy can run a full config and the clock does not
// run. It reports whether the plan is stale at now.
func (s *Sidecar) noteChangeLocked(now time.Time) bool {
	at := s.changeAtLocked(now)
	if !at.IsZero() && s.mayServe && s.changeSince.IsZero() {
		s.changeSince = at
	}
	return !at.IsZero()
}

// Handler serves the health paths. /healthz: 200 while the sidecar runs.
// /readyz: 200 when Ready and before the end of the status, else 503.
// /caddy-livez: 503 when Caddy must restart, else 200; it is for the
// liveness probe of the Caddy container. The bodies are only "ok", "not
// ready" and "restart". The reasons are in the status file and the log.
func (s *Sidecar) Handler() http.Handler {
	mux := http.NewServeMux()
	text := func(w http.ResponseWriter, code int, body string) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(code)
		_, _ = w.Write([]byte(body + "\n"))
	}
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		text(w, http.StatusOK, "ok")
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if s.Ready(s.now()) {
			text(w, http.StatusOK, "ok")
			return
		}
		text(w, http.StatusServiceUnavailable, "not ready")
	})
	mux.HandleFunc("GET /caddy-livez", func(w http.ResponseWriter, _ *http.Request) {
		if s.livezRestart(s.now()) {
			text(w, http.StatusServiceUnavailable, "restart")
			return
		}
		text(w, http.StatusOK, "ok")
	})
	return mux
}

// livezRestart is the answer of /caddy-livez. A process key that no step
// saw yet is a new process on its startup config (or the first key after a
// restart of the sidecar, until its first step, which reads the key before
// any admin request), so the clocks of the old process do not apply to it.
// Its own window starts when a step sees it. So a new process does not
// wait for the loop, also before it listens on the admin socket.
func (s *Sidecar) livezRestart(now time.Time) bool {
	key, _ := s.instance()
	s.mu.Lock()
	defer s.mu.Unlock()
	if key != "" && key != s.seenKey {
		return false
	}
	return s.restartWantedLocked(now)
}

// plan is what one step wants Caddy to run.
type plan struct {
	in     *inputs
	parsed *routes.Parsed
	// digest names the config: the markers and the stage folder follow
	// from it.
	digest string
	marker string
	config []byte
	kind   ConfigKind
	// files are the files of the stage folder, by name.
	files     map[string][]byte
	stageName string
	// reason says why the kind is not Full.
	reason string
	// boundary is the first time at which a certificate of the hosts of
	// the document leaves its validity period, or a certificate that is
	// not valid yet enters it. The plan is stale from then on.
	boundary time.Time
}

// earliest returns the earlier of a and b, where zero is no time.
func earliest(a, b time.Time) time.Time {
	if a.IsZero() || b.Before(a) {
		return b
	}
	return a
}

// loadOf is the load of the config of p.
func loadOf(p *plan, forced bool) *pendingLoad {
	l := &pendingLoad{marker: p.marker, kind: p.kind, stageName: p.stageName, forced: forced}
	if p.kind == ConfigFull {
		l.gen = p.parsed.Document.Generation
		l.certGen = p.in.certGeneration
	}
	return l
}

// Step reads the inputs once, finds out what Caddy runs, loads a config
// when necessary, and updates the status.
func (s *Sidecar) Step(ctx context.Context) {
	now := s.now()
	// The signature comes before the plan: a change during the plan then
	// shows as a change after it.
	sig := s.readSignature(true, now)
	s.stepAfterRead(ctx, now, sig)
}

// stepAfterRead is the part of a step after its read of the signature,
// which is recorded already.
func (s *Sidecar) stepAfterRead(ctx context.Context, now time.Time, sig string) {
	p, err := s.plan(now)
	s.mu.Lock()
	// The clock of a change of the last plan starts before the new plan
	// replaces it, so the new plan does not move its start. The new plan
	// is stale from the first read after its own that gave other inputs.
	s.noteChangeLocked(now)
	s.planSig, s.staleSince = sig, s.nextStale
	s.planBoundary = p.boundary
	s.mu.Unlock()
	s.checkProcess(now)
	// Every admin request of this step goes only to the process of that
	// key: a new process gets no request before a step saw its key. With
	// no key, no request goes out.
	ctx = withProcessKey(ctx, s.instanceKey)
	answered := s.observe(ctx, now)
	if err != nil {
		// Not even the minimal config can be built. Caddy must not keep
		// the routes of an older document.
		if s.stopWanted {
			s.confirmStop(ctx, now)
		} else if safe, _ := s.safeFor(nil); !safe {
			s.stopCaddy(ctx, now, "no config can be built")
		}
		s.settle(now, nil)
		s.inputFault(now, "no config can be built: "+err.Error())
		return
	}
	if p.marker != s.wantMarker {
		// New inputs: try at once, with a new backoff.
		s.wantMarker = p.marker
		s.failures = 0
		s.nextTry = time.Time{}
		s.forceLoad = false
	}
	if s.stopWanted && !s.confirmStop(ctx, now) {
		s.settle(now, p)
		s.inputFault(now, "the sidecar asked caddy to stop, and the stop is not confirmed")
		return
	}
	s.armWindow(now)
	s.settle(now, p)
	confirmed := answered && s.appliedMarker == p.marker
	if s.appliedMarker == p.marker && !s.forceLoad {
		if !answered {
			s.inputFault(now, "the admin socket does not answer")
			return
		}
	} else {
		// Ready ends before a load, because a load can take time.
		s.withdraw(now, "the sidecar loads the config of the mounted inputs")
		// A load without answer can still change Caddy's config. The
		// sidecar sends the next load only after observe found out what
		// Caddy runs, so loads do not queue in a slow Caddy.
		if s.pending == nil && !now.Before(s.nextTry) && s.apply(ctx, now, p) {
			confirmed = s.appliedMarker == p.marker
		}
		s.settle(now, p)
	}
	s.report(ctx, now, p, confirmed)
}

// checkProcess reads the key of the Caddy process. A key that differs from
// the last one is a new process: each start of the Caddy container writes a
// new key before Caddy starts, and the kubelet starts the container again
// only after the old one exited. So the old process is gone, also when the
// new one does not listen on the admin socket yet. The first key is a new
// process too when a step saw no incarnation file before it: only the start
// command writes the file, the volume lives with the pod, and both
// containers mount its folder, so no Caddy container had started then. No
// file after a key changes nothing. A read that fails, or a file that holds
// no key, says nothing about the process: it changes nothing, also before
// the first key.
func (s *Sidecar) checkProcess(now time.Time) {
	key, err := s.instance()
	switch {
	case errors.Is(err, errNoKeyFile):
		if s.instanceKey == "" {
			s.noProcess = true
		}
		return
	case err != nil:
		return
	}
	if key != s.instanceKey && (s.instanceKey != "" || s.noProcess) {
		s.newProcess(now)
	}
	s.instanceKey = key
	s.mu.Lock()
	s.seenKey = key
	s.mu.Unlock()
}

// observe asks Caddy what it runs: first the config of a load without
// answer, then the applied config, and the startup config when the sidecar
// knows of no other. When Caddy runs none of them, a load of unsure can be
// the reason. It returns false when the admin socket does not answer; the
// state that the sidecar knows then stays.
func (s *Sidecar) observe(ctx context.Context, now time.Time) bool {
	confirmed := false
	if l := s.pending; l != nil {
		ok, err := s.admin.HasID(ctx, caddycfg.ServerID(l.marker, caddycfg.HTTPServer))
		if err != nil {
			return false
		}
		s.pending = nil
		switch {
		case ok && !l.forced:
			s.logf("caddy runs the %s config %s; the answer to its load did not arrive", l.kind, l.marker)
			s.loaded(now, l)
			confirmed = true
		case ok:
			// Caddy can still take the forced load later: after a newer
			// config, that brings back this config.
			s.logf("the load of the config %s once more got no answer; the sidecar loads it again", l.marker)
			s.addUnsure(l)
		default:
			// Caddy does not run it now. Caddy can have the request and
			// take it later, so it stays a config that Caddy can run.
			s.logf("caddy does not run the config %s of a load without answer; it can still take it", l.marker)
			s.addUnsure(l)
		}
	}
	if s.appliedKind != ConfigNone && !confirmed {
		ok, err := s.admin.HasID(ctx, caddycfg.ServerID(s.appliedMarker, caddycfg.HTTPServer))
		if err != nil {
			return false
		}
		if ok {
			s.confirmedAt = s.now()
			s.onStartup = false
		} else {
			// A late take of an unsure load shows in the startup check
			// below.
			s.logf("caddy does not run the config %s", s.appliedMarker)
			s.forget()
			s.nextTry = time.Time{}
		}
	}
	if s.appliedKind == ConfigNone {
		ok, err := s.admin.HasID(ctx, caddycfg.ServerID(caddycfg.StartupMarker, caddycfg.HTTPServer))
		if err != nil {
			// The state stays: after a new process, the startup config.
			return false
		}
		if !ok {
			found, err := s.adoptUnsure(ctx, now)
			if err != nil {
				return false
			}
			if found {
				return true
			}
		}
		s.setStartup(ok)
	}
	return true
}

// addUnsure adds l to the loads that Caddy can still take. Loads of one
// config share an entry, which counts them. Past maxUnsure+1 entries the
// state is unknown (safeFor), so more entries change nothing.
func (s *Sidecar) addUnsure(l *pendingLoad) {
	for _, u := range s.unsure {
		if u.marker == l.marker {
			u.waiting++
			return
		}
	}
	if len(s.unsure) > maxUnsure {
		return
	}
	u := *l
	u.waiting = 1
	s.unsure = append(s.unsure, &u)
}

// adoptUnsure finds out whether Caddy took a load of unsure later. That
// load cannot change the config again, so its count goes down, and the
// entry leaves unsure when no other load of its config can still come. In
// an unknown state (more than maxUnsure entries) only a new process helps,
// so it asks nothing: a step sends at most maxUnsure ID checks here.
func (s *Sidecar) adoptUnsure(ctx context.Context, now time.Time) (bool, error) {
	if len(s.unsure) > maxUnsure {
		return false, nil
	}
	for i, u := range s.unsure {
		ok, err := s.admin.HasID(ctx, caddycfg.ServerID(u.marker, caddycfg.HTTPServer))
		if err != nil {
			return false, err
		}
		if ok {
			if u.waiting--; u.waiting <= 0 {
				s.unsure = append(s.unsure[:i:i], s.unsure[i+1:]...)
			}
			s.logf("caddy runs the %s config %s of an earlier load without answer", u.kind, u.marker)
			s.loaded(now, u)
			return true, nil
		}
	}
	return false, nil
}

// newProcess records that a new Caddy process started. The old process is
// gone, with its configs: so a stop is confirmed, and the change clock of
// the old process ends. The admin client sends a request only to the
// process of the key that a step saw, so the new process has no request of
// the sidecar: it runs its startup config, or it does not listen on the
// admin socket yet. The next answer to an ID check can still show
// otherwise.
func (s *Sidecar) newProcess(now time.Time) {
	s.logf("a new caddy process started")
	wasStop := s.stopWanted
	// An unsure load is no config that Caddy ran, so its loss does not
	// skip a backoff.
	lost := s.appliedKind != ConfigNone || s.pending != nil
	s.stopWanted = false
	s.forget()
	s.pending = nil
	s.unsure = nil
	s.onStartup = true
	s.setWindow(time.Time{})
	s.mu.Lock()
	s.changeSince = time.Time{}
	s.mayServe = false
	s.mu.Unlock()
	switch {
	case wasStop:
		// The restart that the sidecar asked for: its backoff applies.
		s.backoff(now, "caddy restarted after the sidecar stopped it")
	case lost:
		// The process lost a config of the sidecar: load at once.
		s.nextTry = time.Time{}
	}
}

// setStartup records whether Caddy runs its startup config.
func (s *Sidecar) setStartup(ok bool) {
	if ok && !s.onStartup {
		s.logf("caddy runs its startup config")
	}
	s.onStartup = ok
	if !ok {
		s.setWindow(time.Time{})
	}
}

// armWindow starts the startup window when Caddy runs its startup config
// and the sidecar wants to load a config now. During a backoff that the
// sidecar chose, the window does not start. A retry does not move it.
func (s *Sidecar) armWindow(now time.Time) {
	if !s.onStartup || s.stopWanted || now.Before(s.nextTry) {
		return
	}
	s.mu.Lock()
	if s.startupSince.IsZero() {
		s.startupSince = now
	}
	s.mu.Unlock()
}

// safeFor reports whether every config that Caddy can run is allowed by p
// (nil: no config can be built), and whether Caddy can run a full config.
// Caddy can run the applied config, or its startup config, and the config
// of a load without answer. The minimal and the startup configs are always
// allowed. A state that the sidecar does not know is not safe.
func (s *Sidecar) safeFor(p *plan) (safe, mayServe bool) {
	want := ""
	if p != nil && p.kind == ConfigFull {
		want = p.marker
	}
	safe = true
	check := func(kind ConfigKind, marker string) {
		if kind == ConfigFull {
			mayServe = true
			safe = safe && marker == want
		}
	}
	switch {
	case s.appliedKind != ConfigNone:
		check(s.appliedKind, s.appliedMarker)
	case !s.onStartup:
		return false, true
	}
	if s.pending != nil {
		check(s.pending.kind, s.pending.marker)
	}
	if len(s.unsure) > maxUnsure {
		return false, true
	}
	for _, u := range s.unsure {
		check(u.kind, u.marker)
	}
	return safe, mayServe
}

// settle updates the change clock from what the sidecar knows of Caddy.
// The clock starts when the state is not safe for p, and it keeps its
// first time. When p is stale and Caddy can run a full config, it starts
// at the time that p became stale. It stops only when p is not stale at
// the time of the settle: a step can take seconds, and a validity limit
// can pass after its start.
func (s *Sidecar) settle(now time.Time, p *plan) {
	safe, mayServe := s.safeFor(p)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mayServe = mayServe
	at := s.changeAtLocked(s.now())
	switch {
	case !safe:
		if s.changeSince.IsZero() {
			s.changeSince = now
		}
	case at.IsZero():
		s.changeSince = time.Time{}
	case mayServe && s.changeSince.IsZero():
		s.changeSince = at
	}
}

// noteMayServe publishes for the input watch whether Caddy can run a full
// config.
func (s *Sidecar) noteMayServe() {
	_, mayServe := s.safeFor(nil)
	s.mu.Lock()
	s.mayServe = mayServe
	s.mu.Unlock()
}

// plan reads the inputs and builds the wanted config. An input that cannot
// be read or is refused gives the minimal config, so Caddy never keeps the
// routes of an older document. A certificate outside its validity period
// at now is not usable. The error is set only when not even the minimal
// config can be built.
func (s *Sidecar) plan(now time.Time) (*plan, error) {
	in, err := readCerts(s.cfg.CertsDir)
	if err != nil {
		// No certificate and no challenge answer that the sidecar can
		// trust: the minimal config without a thumbprint.
		in = &inputs{certs: map[string]certificate{}, badCerts: map[string]string{}, thumbprintErr: errors.New("the certificate Secret cannot be read")}
		return s.minimalPlan(&plan{in: in}, "the certificate Secret cannot be read: "+err.Error())
	}
	// notYet: the start of the validity period of a certificate that is
	// not valid yet.
	notYet := map[string]time.Time{}
	for host, c := range in.certs {
		switch {
		case now.Before(c.notBefore):
			delete(in.certs, host)
			in.badCerts[host] = "the certificate is not valid yet"
			notYet[host] = c.notBefore
		case !c.validAt(now):
			delete(in.certs, host)
			in.badCerts[host] = "the certificate expired"
		}
	}
	p := &plan{in: in}
	raw, err := readRoutes(s.cfg.RoutesFile)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return s.minimalPlan(p, "the route document is not mounted")
	case err != nil:
		return s.minimalPlan(p, "the route document cannot be read: "+err.Error())
	}
	parsed, err := routes.Parse(raw, s.cfg.Space, s.cfg.ServiceCIDRs)
	if err != nil {
		return s.minimalPlan(p, "the route document is refused: "+err.Error())
	}
	if in.thumbprintErr != nil {
		// A preview uses a private, pinned leaf and never answers ACME.
		// Keep custom routes withdrawn until their account is available.
		previews := parsed.Document.Routes[:0]
		for _, rt := range parsed.Document.Routes {
			if _, ok := routes.PreviewNamespace(rt.Host); ok {
				previews = append(previews, rt)
			}
		}
		if len(previews) == 0 {
			return s.minimalPlan(p, in.thumbprintErr.Error())
		}
		parsed.Document.Routes = previews
	}
	p.parsed = parsed
	certHosts := map[string]bool{}
	p.files = map[string][]byte{}
	for _, host := range parsed.Document.Hosts() {
		if c, ok := in.certs[host]; ok {
			certHosts[host] = true
			p.files[host+CertSuffix] = c.pem
			p.boundary = earliest(p.boundary, c.notAfter)
		} else if nb, ok := notYet[host]; ok {
			p.boundary = earliest(p.boundary, nb)
		}
	}
	render := func(digest string) ([]byte, error) {
		layout := s.cfg.Layout
		layout.CertFolder = filepath.Join(s.cfg.StageDir, caddycfg.StageFolderName(digest))
		return caddycfg.Render(caddycfg.Input{
			Document:   parsed.Document,
			Thumbprint: in.thumbprint,
			CertHosts:  certHosts,
			Marker:     caddycfg.FullMarker(digest),
			Layout:     layout,
		})
	}
	probe, err := render(zeroDigest)
	if err == nil {
		p.digest = configDigest(ConfigFull, probe, parsed.Document.Generation, in.certGeneration, p.files)
		p.config, err = render(p.digest)
	}
	if err == nil && len(p.config) > caddycfg.MaxRenderedBytes {
		err = fmt.Errorf("the config has %d bytes, more than %d", len(p.config), caddycfg.MaxRenderedBytes)
	}
	if err != nil {
		// The document passed the parser, so the template cannot build
		// it: serve the minimal config.
		return s.minimalPlan(p, "the config cannot be built: "+err.Error())
	}
	p.kind = ConfigFull
	p.marker = caddycfg.FullMarker(p.digest)
	p.stageName = caddycfg.StageFolderName(p.digest)
	return p, nil
}

// minimalPlan makes p the minimal config for reason. The thumbprint stays
// when the certificate Secret was read and the thumbprint is valid: the
// challenge answer does not depend on the route document.
func (s *Sidecar) minimalPlan(p *plan, reason string) (*plan, error) {
	p.parsed = nil
	p.files = nil
	p.boundary = time.Time{}
	p.kind = ConfigMinimal
	p.stageName = ""
	p.reason = reason
	probe, err := caddycfg.Minimal(p.in.thumbprint, caddycfg.MinimalMarker(zeroDigest), s.cfg.Layout)
	if err != nil {
		return p, err
	}
	p.digest = configDigest(ConfigMinimal, probe, 0, 0, nil)
	p.marker = caddycfg.MinimalMarker(p.digest)
	p.config, err = caddycfg.Minimal(p.in.thumbprint, p.marker, s.cfg.Layout)
	return p, err
}

// configDigest names a config by everything that Caddy gets: the config
// rendered with the placeholder marker and stage folder, the files of the
// stage folder, and the two generations of the status. So any change of
// an input of the render gives a new marker, and the sidecar loads it.
func configDigest(kind ConfigKind, probe []byte, routesGen, certGen int64, files map[string][]byte) string {
	h := sha256.New()
	write := func(parts ...[]byte) {
		for _, b := range parts {
			h.Write([]byte(strconv.Itoa(len(b))))
			h.Write([]byte{0})
			h.Write(b)
		}
	}
	write([]byte(kind), probe, []byte(strconv.FormatInt(routesGen, 10)), []byte(strconv.FormatInt(certGen, 10)))
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		write([]byte(name), files[name])
	}
	return hex.EncodeToString(h.Sum(nil))
}

// refusal says why a load of a config of kind did not go through, for a
// refusal error (isRefusal).
func refusal(kind ConfigKind, err error) string {
	var r *RefusalError
	if errors.As(err, &r) {
		return fmt.Sprintf("caddy refused the %s config (HTTP %d)", strings.ToLower(string(kind)), r.Status)
	}
	return fmt.Sprintf("the %s config is larger than the load limit", strings.ToLower(string(kind)))
}

// apply loads the config of p. A full config that cannot be staged or that
// Caddy refuses gives the minimal config, and a refused minimal config
// stops Caddy. It returns true when Caddy confirmed the config of p.
func (s *Sidecar) apply(ctx context.Context, now time.Time, p *plan) bool {
	if p.kind == ConfigFull {
		if err := s.stage(p); err != nil {
			s.fallback(ctx, now, p, "the certificates cannot be staged: "+err.Error())
			return false
		}
	}
	l := loadOf(p, s.forceLoad && s.appliedMarker == p.marker)
	err := s.load(ctx, l, p.config)
	switch {
	case err == nil:
		s.loaded(now, l)
		return true
	case isNotSent(err):
		s.notSent(now, l, err)
		return false
	case !isRefusal(err):
		s.unreachable(now, l, err)
		return false
	}
	reason := refusal(p.kind, err)
	s.logf("%s: %s", reason, p.marker)
	if p.kind == ConfigFull {
		s.fallback(ctx, now, p, reason)
		return false
	}
	s.stopCaddy(ctx, now, reason)
	return false
}

// fallback loads the minimal config in place of the full config of p, and
// retries the full config after the backoff.
func (s *Sidecar) fallback(ctx context.Context, now time.Time, p *plan, reason string) {
	mm := caddycfg.MinimalMarker(p.digest)
	minimal, err := caddycfg.Minimal(p.in.thumbprint, mm, s.cfg.Layout)
	if err != nil {
		s.stopCaddy(ctx, now, reason+"; the minimal config cannot be built")
		return
	}
	l := &pendingLoad{marker: mm, kind: ConfigMinimal, fallbackReason: reason}
	err = s.load(ctx, l, minimal)
	switch {
	case err == nil:
		s.loaded(now, l)
	case isNotSent(err):
		s.notSent(now, l, err)
	case isRefusal(err):
		s.stopCaddy(ctx, now, reason+"; "+refusal(ConfigMinimal, err)+" too")
	default:
		s.unreachable(now, l, err)
	}
}

// load sends the config cfg of l. The load is pending from before its
// request, and the input watch sees that: Caddy can take it at any time
// after the request goes out. A refused load and a load that was not sent
// end it.
func (s *Sidecar) load(ctx context.Context, l *pendingLoad, cfg []byte) error {
	s.pending = l
	s.noteMayServe()
	err := s.admin.Load(ctx, cfg)
	if err != nil && (isRefusal(err) || isNotSent(err)) {
		s.pending = nil
		s.noteMayServe()
	}
	return err
}

// notSent records a load that did not reach Caddy: the dial failed, or
// the incarnation file has no key or the key of another process. The
// sidecar tries again at the next poll.
func (s *Sidecar) notSent(now time.Time, l *pendingLoad, err error) {
	s.lastError = "the load did not reach caddy: " + err.Error()
	s.logf("%s; the sidecar tries the config %s again at the next poll", s.lastError, l.marker)
	s.nextTry = s.retryAt(now)
}

// loaded records that Caddy runs the config of l: its load got an answer,
// or Caddy confirmed the config of a load without answer.
func (s *Sidecar) loaded(now time.Time, l *pendingLoad) {
	s.appliedMarker = l.marker
	s.appliedKind = l.kind
	if l.kind == ConfigFull {
		s.appliedGen = l.gen
		s.appliedCertGen = l.certGen
	}
	s.confirmedAt = s.now()
	s.onStartup = false
	s.pending = nil
	s.forceLoad = false
	s.serving = map[string]servedAt{}
	s.lastTLSCheck = time.Time{}
	s.mismatchSince = time.Time{}
	s.setWindow(time.Time{})
	if l.fallbackReason != "" {
		s.cleanStage("")
		s.backoff(now, l.fallbackReason)
		return
	}
	s.logf("caddy runs the %s config %s (routes generation %d, certificate generation %d)",
		l.kind, l.marker, s.appliedGen, s.appliedCertGen)
	s.cleanStage(l.stageName)
	s.failures = 0
	s.lastError = ""
	s.nextTry = time.Time{}
}

// retryAt is the time of a retry at the next poll. It is half a poll
// away, so the next tick of the loop is after it also with timer jitter.
func (s *Sidecar) retryAt(now time.Time) time.Time { return now.Add(s.cfg.Poll / 2) }

// unreachable records a load that got no answer. Caddy can run its config
// or the config before it, so observe asks Caddy at the next poll, and the
// sidecar sends no other load before that.
func (s *Sidecar) unreachable(now time.Time, l *pendingLoad, err error) {
	s.pending = l
	s.lastError = "the admin socket does not answer: " + err.Error()
	s.logf("%s; the sidecar checks the config %s at the next poll", s.lastError, l.marker)
	s.nextTry = s.retryAt(now)
}

// stopCaddy stops Caddy: its container then restarts on the startup
// config, which has no route. Caddy can exit before its answer arrives, so
// an error leaves the stop not confirmed: the sidecar keeps the applied
// config as Caddy's state and checks again at the next poll.
func (s *Sidecar) stopCaddy(ctx context.Context, now time.Time, reason string) {
	s.logf("%s; the sidecar stops caddy", reason)
	if err := s.admin.Stop(ctx); err != nil {
		s.stopWanted = true
		s.lastError = reason + "; the stop of caddy is not confirmed"
		s.logf("%s", s.lastError)
		s.nextTry = s.retryAt(now)
		return
	}
	s.stopConfirmed()
	s.backoff(now, reason+"; the sidecar stopped caddy")
}

// confirmStop checks a stop that is not confirmed. Caddy runs no route of
// the sidecar when it runs its startup config, so that confirms the stop.
// Until then the sidecar asks Caddy to stop again, once per poll.
func (s *Sidecar) confirmStop(ctx context.Context, now time.Time) bool {
	if s.onStartup {
		s.logf("caddy runs its startup config: the stop is confirmed")
		s.stopConfirmed()
		return true
	}
	if now.Before(s.nextTry) {
		return false
	}
	if err := s.admin.Stop(ctx); err == nil {
		s.logf("caddy stopped")
		s.stopConfirmed()
		return true
	}
	s.nextTry = s.retryAt(now)
	return false
}

// stopConfirmed records a stop of Caddy. Caddy restarts on its startup
// config. The sidecar asked for that restart, so it starts no startup
// window before its backoff ends.
func (s *Sidecar) stopConfirmed() {
	s.stopWanted = false
	s.forget()
	s.pending = nil
	s.onStartup = true
	s.setWindow(time.Time{})
}

// forget records that Caddy runs no config of the sidecar.
func (s *Sidecar) forget() {
	s.appliedMarker = ""
	s.appliedKind = ConfigNone
	s.serving = map[string]servedAt{}
	s.mismatchSince = time.Time{}
	s.forceLoad = false
}

// backoff records a refused step: the next try of the same inputs waits
// 1 s, 2 s, 4 s and so on, up to MaxBackoff.
func (s *Sidecar) backoff(now time.Time, reason string) {
	s.failures++
	s.lastError = reason
	d := firstBackoff
	for i := 1; i < s.failures && d < s.cfg.MaxBackoff; i++ {
		d *= 2
	}
	d = min(d, s.cfg.MaxBackoff)
	s.nextTry = now.Add(d)
	s.logf("%s (next try in %s)", reason, d)
}

// stage writes the certificates of the document's hosts into a subfolder
// of StageDir. A folder of that name is used again only when it has
// exactly the files, modes and group that stage writes; else the sidecar
// writes it again. The folder keeps the set-group-ID bit of StageDir, so
// its files get the group of the volume (fsGroup).
func (s *Sidecar) stage(p *plan) error {
	parent, err := os.Stat(s.cfg.StageDir)
	if err != nil {
		return err
	}
	setgid := parent.Mode()&os.ModeSetgid != 0
	// A new file gets the group of a set-group-ID folder, else the
	// effective group of the sidecar.
	gid := os.Getegid()
	if st, ok := parent.Sys().(*syscall.Stat_t); ok && setgid {
		gid = int(st.Gid)
	}
	dst := filepath.Join(s.cfg.StageDir, p.stageName)
	if _, err := os.Lstat(dst); err == nil {
		if stagedMatches(dst, p.files, gid, setgid) {
			return nil
		}
		s.logf("the stage folder %s does not have the files of the config; the sidecar writes it again", p.stageName)
		if err := os.RemoveAll(dst); err != nil {
			return err
		}
	}
	tmp, err := os.MkdirTemp(s.cfg.StageDir, stageTempPrefix)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.RemoveAll(tmp)
		}
	}()
	mode := stageFolderMode
	if setgid {
		mode |= os.ModeSetgid
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	for name, b := range p.files {
		if err := writeStaged(filepath.Join(tmp, name), b); err != nil {
			return err
		}
	}
	if err := os.Rename(tmp, dst); err != nil {
		return err
	}
	ok = true
	return nil
}

// writeStaged writes a new file with stagedFileMode. It sets the mode on
// the open descriptor, so the umask does not change it.
func writeStaged(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, stagedFileMode)
	if err != nil {
		return err
	}
	err = f.Chmod(stagedFileMode)
	if err == nil {
		_, err = f.Write(b)
	}
	return errors.Join(err, f.Close())
}

// stagedMatches reports whether the folder dir is what stage writes: a
// folder with stageFolderMode, the set-group-ID bit when setgid, and the
// group gid, with exactly the files of want, each a regular file with
// stagedFileMode, one link and the group gid.
func stagedMatches(dir string, want map[string][]byte, gid int, setgid bool) bool {
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return false
	}
	mode := os.ModeDir | stageFolderMode
	if setgid {
		mode |= os.ModeSetgid
	}
	if st, ok := info.Sys().(*syscall.Stat_t); info.Mode() != mode || !ok || int(st.Gid) != gid {
		return false
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != len(want) {
		return false
	}
	for _, e := range entries {
		b, ok := want[e.Name()]
		if !ok {
			return false
		}
		path := filepath.Join(dir, e.Name())
		info, err := os.Lstat(path)
		if err != nil || info.Mode() != stagedFileMode {
			return false
		}
		if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Nlink != 1 || int(st.Gid) != gid {
			return false
		}
		got, err := readSmall(path)
		if err != nil || !bytes.Equal(got, b) {
			return false
		}
	}
	return true
}

// cleanStage removes the stage folders of other configs.
func (s *Sidecar) cleanStage(keep string) {
	entries, err := os.ReadDir(s.cfg.StageDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		if name == keep || !e.IsDir() {
			continue
		}
		if stageRE.MatchString(name) || strings.HasPrefix(name, stageTempPrefix) {
			_ = os.RemoveAll(filepath.Join(s.cfg.StageDir, name))
		}
	}
}

// staleAfter is how long the evidence of a Ready status stays valid: three
// polls and one round of TLS checks.
func (s *Sidecar) staleAfter() time.Duration {
	return 3*s.cfg.Poll + s.tlsTimeout
}

// checkTLS checks the served certificates of the hosts of p, all at the
// same time and within tlsTimeout. The first failed check ends Ready at
// once, before the other checks are done. It returns true when a check
// failed.
func (s *Sidecar) checkTLS(ctx context.Context, now time.Time, p *plan, hosts []string) bool {
	recheck := now.Sub(s.lastTLSCheck) >= s.cfg.TLSCheckEvery
	if recheck {
		s.lastTLSCheck = now
	}
	var todo []string
	for _, host := range hosts {
		c, ok := p.in.certs[host]
		if !ok {
			continue
		}
		if got, seen := s.serving[host]; seen && got.sum == c.leafSum && !recheck {
			continue
		}
		todo = append(todo, host)
	}
	if len(todo) == 0 {
		return false
	}
	type result struct {
		host string
		sum  [32]byte
		err  error
	}
	results := make(chan result, len(todo))
	cctx, cancel := context.WithTimeout(ctx, s.tlsTimeout)
	defer cancel()
	at := s.now()
	for _, host := range todo {
		go func() {
			sum, err := s.served(cctx, s.cfg.TLSAddr, host)
			results <- result{host: host, sum: sum, err: err}
		}()
	}
	failed := false
	for range todo {
		r := <-results
		c := p.in.certs[r.host]
		// The certificate must still be valid when the answer is there.
		valid := c.validAt(s.now())
		if r.err == nil && r.sum == c.leafSum && valid {
			s.serving[r.host] = servedAt{sum: r.sum, at: at}
			continue
		}
		delete(s.serving, r.host)
		if !failed {
			failed = true
			reason := "caddy does not serve the certificate of " + r.host
			if !valid {
				reason = "the certificate of " + r.host + " is outside its validity period"
			}
			s.withdraw(now, reason)
		}
	}
	return failed
}

// report checks the served certificates and publishes the status. Ready
// needs the full config of p, confirmed by Caddy in this step.
func (s *Sidecar) report(ctx context.Context, now time.Time, p *plan, confirmed bool) {
	var hosts []string
	if p.parsed != nil {
		hosts = p.parsed.Document.Hosts()
	}
	full := confirmed && p.kind == ConfigFull && s.appliedMarker == p.marker
	mismatch := full && s.checkTLS(ctx, now, p, hosts)
	s.checkMismatch(now, full, mismatch)
	// The status is of the time when it is built: a certificate can leave
	// its validity period after the start of the step.
	at := s.now()

	ready := true
	reason := ""
	// tlsUntil is the end of the oldest good TLS check.
	var tlsUntil time.Time
	statuses := make([]HostStatus, 0, len(hosts))
	for _, host := range hosts {
		hs := HostStatus{Host: host}
		c, ok := p.in.certs[host]
		switch {
		case ok:
			hs.Serial = c.serial
			hs.NotAfter = c.notAfter.UTC().Format(time.RFC3339)
			got, seen := s.serving[host]
			switch {
			case !c.validAt(at):
				hs.TLS = TLSInvalid
				hs.Message = hostOutsideValidity
				if ready {
					ready, reason = false, "the certificate of "+host+" is outside its validity period"
				}
			case full && seen && got.sum == c.leafSum:
				hs.TLS = TLSServing
				if end := got.at.Add(s.cfg.TLSCheckEvery); tlsUntil.IsZero() || end.Before(tlsUntil) {
					tlsUntil = end
				}
			default:
				hs.TLS = TLSLoading
				if ready {
					ready, reason = false, "caddy does not serve the certificate of "+host+" yet"
				}
			}
		case p.in.badCerts[host] != "":
			hs.TLS = TLSInvalid
			hs.Message = p.in.badCerts[host]
		default:
			hs.TLS = TLSPending
		}
		statuses = append(statuses, hs)
	}
	switch {
	case p.kind != ConfigFull:
		ready, reason = false, p.reason
		if s.appliedMarker != p.marker && s.lastError != "" {
			reason += "; " + s.lastError
		}
	case s.appliedMarker != p.marker:
		ready, reason = false, "caddy does not run the config of the mounted inputs yet"
		if s.lastError != "" {
			reason += ": " + s.lastError
		}
	case !confirmed:
		ready, reason = false, "the admin socket does not answer"
	}
	if safe, _ := s.safeFor(p); ready && !safe {
		// An earlier load without answer can still change the config.
		ready, reason = false, "caddy can still take an earlier load that got no answer"
	}
	st := Status{
		Space:                 s.cfg.Space,
		CertGeneration:        p.in.certGeneration,
		AppliedGeneration:     s.appliedGen,
		AppliedCertGeneration: s.appliedCertGen,
		Config:                s.appliedKind,
		Ready:                 ready,
		Reason:                reason,
		Hosts:                 statuses,
		Dropped:               []routes.Dropped{},
		Updated:               at.UTC().Format(time.RFC3339),
	}
	if ready {
		// The status is as fresh as its oldest evidence: the confirmation
		// of the config, and the oldest TLS check.
		until := s.confirmedAt
		if !tlsUntil.IsZero() && tlsUntil.Before(until) {
			until = tlsUntil
		}
		st.ReadyUntil = until.Add(s.staleAfter())
		if !p.boundary.IsZero() && p.boundary.Before(st.ReadyUntil) {
			st.ReadyUntil = p.boundary
		}
	}
	if p.parsed != nil {
		st.RoutesGeneration = p.parsed.Document.Generation
		st.Dropped = append(st.Dropped, p.parsed.Dropped...)
	}
	s.publish(st)
}

// checkMismatch asks for one more load when Caddy serves another leaf than
// a staged certificate for reloadAfter: a load with must-revalidate reads
// the stage folder again. It happens once per config, so a lasting fault
// does not reload in a loop, and the status stays not Ready.
func (s *Sidecar) checkMismatch(now time.Time, full, mismatch bool) {
	if !full || !mismatch {
		s.mismatchSince = time.Time{}
		return
	}
	if s.mismatchSince.IsZero() {
		s.mismatchSince = now
		return
	}
	if now.Sub(s.mismatchSince) >= reloadAfter && s.reloadedFor != s.appliedMarker {
		s.logf("caddy does not serve a staged certificate for %s; the sidecar loads the config once more", reloadAfter)
		s.reloadedFor = s.appliedMarker
		s.forceLoad = true
	}
}

// withdraw ends a Ready status at once.
func (s *Sidecar) withdraw(now time.Time, reason string) {
	if s.Status().Ready {
		s.inputFault(now, reason)
	}
}

// inputFault publishes a not-Ready status for a step that could not read
// its inputs or reach Caddy. The rest of the last status stays.
func (s *Sidecar) inputFault(now time.Time, reason string) {
	st := s.Status()
	st.Ready = false
	st.ReadyUntil = time.Time{}
	st.Reason = reason
	st.Config = s.appliedKind
	st.Updated = now.UTC().Format(time.RFC3339)
	s.publish(st)
}

// hostOutsideValidity is the message of a host whose certificate is
// outside its validity period.
const hostOutsideValidity = "the certificate is outside its validity period"

// expireHosts marks each Serving host whose certificate ended at now as
// Invalid, and reports whether it changed a host. A status that a step did
// not build (a fault, or a withdraw of the input watch) keeps the hosts of
// the last step, and a certificate can end after that step. An end that
// cannot be read counts as passed.
func expireHosts(hosts []HostStatus, now time.Time) bool {
	changed := false
	for i := range hosts {
		h := &hosts[i]
		if h.TLS != TLSServing {
			continue
		}
		if end, err := time.Parse(time.RFC3339, h.NotAfter); err == nil && now.Before(end) {
			continue
		}
		h.TLS, h.Message = TLSInvalid, hostOutsideValidity
		changed = true
	}
	return changed
}

// publish makes st the status. A Ready status of a plan that is stale at
// the time of the publish is published as not Ready, and a Serving host
// whose certificate ended is published as Invalid.
func (s *Sidecar) publish(st Status) {
	now := s.now()
	s.mu.Lock()
	if st.Ready && !s.changeAtLocked(now).IsZero() {
		st.Ready = false
		st.ReadyUntil = time.Time{}
		st.Reason = reasonInputsChanged
	}
	expireHosts(st.Hosts, now)
	st.RestartWanted = s.restartWantedLocked(now)
	s.status = st
	line := s.logLineLocked()
	s.mu.Unlock()
	if line != "" {
		s.logf("%s", line)
	}
	s.writeStatusFile()
}

// logLineLocked returns the summary line of the status when it changed
// since the last one, else "".
func (s *Sidecar) logLineLocked() string {
	st := s.status
	line := fmt.Sprintf("ready=%t config=%s restart=%t reason=%q", st.Ready, st.Config, st.RestartWanted, st.Reason)
	if line == s.lastLog {
		return ""
	}
	s.lastLog = line
	return line
}

// writeStatusFile writes the current status to the status file. The
// writes go one at a time, and each writes the status of its own time, so
// the last write has the newest status.
func (s *Sidecar) writeStatusFile() {
	if s.cfg.StatusFile == "" {
		return
	}
	s.fileMu.Lock()
	defer s.fileMu.Unlock()
	if err := writeStatus(s.cfg.StatusFile, s.Status()); err != nil {
		s.logf("the status file cannot be written: %v", err)
	}
}

func (s *Sidecar) logf(format string, args ...any) { s.cfg.Logf(format, args...) }

// writeStatus writes st to path with one rename.
func writeStatus(path string, st Status) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".status-")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_, werr := tmp.Write(append(b, '\n'))
	cerr := tmp.Close()
	if err := errors.Join(werr, cerr, os.Chmod(name, 0o644)); err != nil {
		_ = os.Remove(name)
		return err
	}
	return os.Rename(name, path)
}

// servedLeaf makes a TLS handshake with addr for the server name host and
// returns the SHA-256 of the leaf certificate. It does not verify the
// chain, because it only compares the leaf with the Secret's certificate.
// ctx limits the dial and the handshake.
func servedLeaf(ctx context.Context, addr, host string) ([32]byte, error) {
	d := tls.Dialer{Config: &tls.Config{
		ServerName: host,
		// The check compares the leaf with the Secret's certificate. It
		// sends no data.
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
	}}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return [32]byte{}, err
	}
	defer func() { _ = conn.Close() }()
	tc, ok := conn.(*tls.Conn)
	if !ok {
		return [32]byte{}, errors.New("the connection is not a TLS connection")
	}
	cs := tc.ConnectionState()
	if len(cs.PeerCertificates) == 0 {
		return [32]byte{}, errors.New("the server sent no certificate")
	}
	return sha256.Sum256(cs.PeerCertificates[0].Raw), nil
}
