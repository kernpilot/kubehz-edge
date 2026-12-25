package sidecar

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/kernpilot/kubehz-edge/spaceingress/caddycfg"
	"github.com/kernpilot/kubehz-edge/spaceingress/routes"
)

const (
	testSpace      = "shop"
	testThumbprint = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
)

// fakeAdmin is Caddy's admin API in memory.
type fakeAdmin struct {
	// startup is the startup config: a new process runs it.
	startup []byte
	current []byte
	// inst numbers the Caddy process. A new number is a new process.
	inst int
	// loads are the configs that Caddy took. attempts counts every load,
	// and tried is the config of the last one.
	loads    [][]byte
	attempts int
	tried    []byte
	stops    int
	refuse   func(cfg []byte) error
	// down: no request gets an answer (errDown).
	down bool
	// stopErr: a stop gets no answer, and Caddy keeps its config.
	stopErr error
	// loadErr: a load gets no answer, and Caddy does not take it.
	loadErr error
	// lostAnswer: Caddy takes a load, and its answer is lost.
	lostAnswer bool
	// hasIDErr: an ID check gets no answer.
	hasIDErr error
	// loadHook runs at the start of each load.
	loadHook func()
	// notSent counts the requests that did not reach this process.
	notSent int
	// connRefused: a dial fails, so no request reaches Caddy.
	connRefused bool
	// queue: Caddy has the request of a load but takes it only at
	// commitQueued, and the answer is lost. A new process drops them.
	queue  bool
	queued [][]byte
	// idLimited: only idAnswers more ID checks get an answer, then errDown.
	idLimited bool
	idAnswers int
	// idHook runs at the start of each ID check that reaches Caddy.
	idHook func()
	// absent: no Caddy container started yet, so there is no key.
	absent bool
	// keyErr: a read of the incarnation file fails.
	keyErr error
}

// errDown: the admin socket does not answer (a listener that does not
// accept, or a deadline). The request can still reach Caddy.
var errDown = errors.New("context deadline exceeded")

// readKey is the read of the incarnation file of the fake (the sidecar's
// instance): no file while absent, and keyErr for a read that fails.
func (f *fakeAdmin) readKey() (string, error) {
	switch {
	case f.keyErr != nil:
		return "", f.keyErr
	case f.absent:
		return "", errNoKeyFile
	}
	return "p" + strconv.Itoa(f.inst), nil
}

// key is the process key of the fake, as the admin client reads it.
func (f *fakeAdmin) key() string {
	k, _ := f.readKey()
	return k
}

// keyIn is the key in the incarnation file at path, or "".
func keyIn(path string) string {
	k, _ := readIncarnation(path)()
	return k
}

// reach returns the error of a request that does not reach this process,
// as the client of NewAdmin does: the context has no key or the key of
// another process, or the dial fails.
func (f *fakeAdmin) reach(ctx context.Context) error {
	switch want := processKeyFrom(ctx); {
	case want == "":
		f.notSent++
		return &notSentError{errNoProcess}
	case want != f.key():
		f.notSent++
		return &notSentError{errProcessChanged}
	case f.connRefused:
		f.notSent++
		return &notSentError{errDown}
	}
	return nil
}

// commitQueued makes Caddy take the oldest queued load.
func (f *fakeAdmin) commitQueued() {
	cfg := f.queued[0]
	f.queued = f.queued[1:]
	f.loads = append(f.loads, cfg)
	f.current = cfg
}

func (f *fakeAdmin) Load(ctx context.Context, cfg []byte) error {
	if err := f.reach(ctx); err != nil {
		return err
	}
	f.attempts++
	f.tried = cfg
	if f.loadHook != nil {
		f.loadHook()
	}
	if f.down {
		return errDown
	}
	if f.loadErr != nil {
		return f.loadErr
	}
	if f.refuse != nil {
		if err := f.refuse(cfg); err != nil {
			return err
		}
	}
	if f.queue {
		f.queued = append(f.queued, cfg)
		return errors.New("context deadline exceeded")
	}
	f.loads = append(f.loads, cfg)
	f.current = cfg
	if f.lostAnswer {
		return errors.New("EOF")
	}
	return nil
}

func (f *fakeAdmin) Stop(ctx context.Context) error {
	if err := f.reach(ctx); err != nil {
		return err
	}
	f.stops++
	if f.stopErr != nil {
		return f.stopErr
	}
	f.restart()
	return nil
}

// restart is a new Caddy process on the startup config.
func (f *fakeAdmin) restart() {
	f.inst++
	f.current = f.startup
	f.queued = nil
}

// restartUnbound is a new Caddy container whose process does not listen
// on the admin socket yet: its key is in the incarnation file, and a dial
// fails (connRefused) until the test clears connRefused.
func (f *fakeAdmin) restartUnbound() {
	f.restart()
	f.connRefused = true
}

func (f *fakeAdmin) HasID(ctx context.Context, id string) (bool, error) {
	if err := f.reach(ctx); err != nil {
		return false, err
	}
	if f.idHook != nil {
		f.idHook()
	}
	if f.down {
		return false, errDown
	}
	if f.hasIDErr != nil {
		return false, f.hasIDErr
	}
	if f.idLimited {
		if f.idAnswers == 0 {
			return false, errDown
		}
		f.idAnswers--
	}
	return bytes.Contains(f.current, []byte(`"@id":"`+id+`"`)), nil
}

func refuseFull(cfg []byte) error {
	if bytes.Contains(cfg, []byte("reverse_proxy")) {
		return &RefusalError{Status: 400}
	}
	return nil
}

func refuseAll([]byte) error { return &RefusalError{Status: 400} }

type testCert struct {
	pem []byte
	sum [32]byte
}

// makeCert makes a self-signed certificate for host and the extra names,
// valid for 400 days up to notAfter.
func makeCert(t *testing.T, host string, serial int64, notAfter time.Time, extra ...string) testCert {
	t.Helper()
	return makeCertWith(t, host, serial, func(c *x509.Certificate) {
		c.NotBefore = notAfter.Add(-400 * 24 * time.Hour)
		c.NotAfter = notAfter
		c.DNSNames = append(c.DNSNames, extra...)
	})
}

// makeCertWindow makes a certificate for host, valid from notBefore to
// notAfter.
func makeCertWindow(t *testing.T, host string, serial int64, notBefore, notAfter time.Time) testCert {
	t.Helper()
	return makeCertWith(t, host, serial, func(c *x509.Certificate) {
		c.NotBefore, c.NotAfter = notBefore, notAfter
	})
}

// makeCertWith makes a self-signed certificate for host after change.
func makeCertWith(t *testing.T, host string, serial int64, change func(*x509.Certificate)) testCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	change(tmpl)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	_ = pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	_ = pem.Encode(&b, &pem.Block{Type: "PRIVATE KEY", Bytes: kb})
	return testCert{pem: b.Bytes(), sum: sha256.Sum256(der)}
}

type env struct {
	t      *testing.T
	dir    string
	s      *Sidecar
	admin  *fakeAdmin
	clock  time.Time
	served map[string][32]byte
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	for _, d := range []string{"config", "certs", "stage", "status"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	e := &env{t: t, dir: dir, admin: &fakeAdmin{}, clock: time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC), served: map[string][32]byte{}}
	l := caddycfg.DefaultLayout()
	l.AdminSocket = filepath.Join(dir, "admin.sock")
	startup, err := caddycfg.Startup(l)
	if err != nil {
		t.Fatal(err)
	}
	// Caddy starts on its startup config.
	e.admin.startup, e.admin.current = startup, startup
	s, err := newSidecar(Config{
		Space:        testSpace,
		RoutesFile:   filepath.Join(dir, "config", RoutesKey),
		CertsDir:     filepath.Join(dir, "certs"),
		StageDir:     filepath.Join(dir, "stage"),
		StatusFile:   filepath.Join(dir, "status", "status.json"),
		ServiceCIDRs: []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12"), netip.MustParsePrefix("fd00::/108")},
		Layout:       l,
		Logf:         t.Logf,
	}, e.admin)
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return e.clock }
	s.instance = func() (string, error) { return e.admin.readKey() }
	s.served = func(_ context.Context, _, host string) ([32]byte, error) {
		sum, ok := e.served[host]
		if !ok {
			return [32]byte{}, errors.New("no certificate for the name")
		}
		return sum, nil
	}
	e.s = s
	return e
}

func (e *env) write(rel string, b []byte) {
	e.t.Helper()
	if err := os.WriteFile(filepath.Join(e.dir, rel), b, 0o644); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) remove(rel string) {
	e.t.Helper()
	if err := os.Remove(filepath.Join(e.dir, rel)); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) routes(gen int64, rs ...routes.Route) {
	e.t.Helper()
	b, err := routes.Marshal(routes.Document{APIVersion: routes.APIVersion, Space: testSpace, Generation: gen, Routes: rs})
	if err != nil {
		e.t.Fatal(err)
	}
	e.write(filepath.Join("config", RoutesKey), b)
}

func (e *env) step() Status {
	e.s.Step(context.Background())
	return e.s.Status()
}

func route(host, path string) routes.Route {
	return routes.Route{Host: host, Path: path, PathType: routes.PathPrefix, Backend: routes.Backend{ClusterIP: "10.96.0.10", Port: 80}, Options: routes.DefaultOptions()}
}

func hostState(st Status, host string) HostStatus {
	for _, h := range st.Hosts {
		if h.Host == host {
			return h
		}
	}
	return HostStatus{}
}

func stageDirs(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(dir, "stage"))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

// setup gives a document with two hosts, and a certificate for one of them.
func setup(t *testing.T) (*env, testCert) {
	e := newEnv(t)
	e.routes(1, route("shop.example.com", "/"), route("new.example.com", "/"))
	e.write("certs/thumbprint", []byte(testThumbprint+"\n"))
	e.write("certs/generation", []byte("5"))
	c := makeCert(t, "shop.example.com", 1001, e.clock.Add(90*24*time.Hour))
	e.write("certs/shop.example.com.pem", c.pem)
	return e, c
}

func TestReadyWithServedCertificate(t *testing.T) {
	e, c := setup(t)
	e.served["shop.example.com"] = c.sum
	st := e.step()
	if len(e.admin.loads) != 1 || !bytes.Contains(e.admin.loads[0], []byte("reverse_proxy")) {
		t.Fatalf("loads %d", len(e.admin.loads))
	}
	if !st.Ready || st.Config != ConfigFull || st.AppliedGeneration != 1 || st.AppliedCertGeneration != 5 || st.RoutesGeneration != 1 || st.CertGeneration != 5 {
		t.Fatalf("status %+v", st)
	}
	if h := hostState(st, "shop.example.com"); h.TLS != TLSServing || h.Serial != "1001" {
		t.Fatalf("shop %+v", h)
	}
	// A host without a certificate does not block readiness.
	if h := hostState(st, "new.example.com"); h.TLS != TLSPending {
		t.Fatalf("new %+v", h)
	}
	// The config has HTTPS only for the host with the certificate, from the
	// stage folder of this config.
	cfg := e.admin.current
	if !bytes.Contains(cfg, []byte(`"sni":[`)) || bytes.Count(cfg, []byte(`"shop.example.com"`)) < 2 {
		t.Fatalf("config: %s", cfg)
	}
	dirs := stageDirs(t, e.dir)
	if len(dirs) != 1 || !stageRE.MatchString(dirs[0]) || !bytes.Contains(cfg, []byte(filepath.Join(e.dir, "stage", dirs[0]))) {
		t.Fatalf("stage %v", dirs)
	}
	staged, err := os.ReadDir(filepath.Join(e.dir, "stage", dirs[0]))
	if err != nil || len(staged) != 1 || staged[0].Name() != "shop.example.com.pem" {
		t.Fatalf("staged %v %v", staged, err)
	}
	b, err := os.ReadFile(filepath.Join(e.dir, "stage", dirs[0], "shop.example.com.pem"))
	if err != nil || !bytes.Equal(b, c.pem) {
		t.Fatalf("staged file: %v", err)
	}

	// The status file has the same state.
	var file Status
	raw, err := os.ReadFile(filepath.Join(e.dir, "status", "status.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &file); err != nil || !file.Ready || len(file.Hosts) != 2 {
		t.Fatalf("status file %s %v", raw, err)
	}

	// No change: no load.
	e.step()
	if len(e.admin.loads) != 1 {
		t.Fatalf("loads %d", len(e.admin.loads))
	}
}

func TestNotReadyUntilTheCertificateIsServed(t *testing.T) {
	e, c := setup(t)
	st := e.step()
	if st.Ready || hostState(st, "shop.example.com").TLS != TLSLoading || !strings.Contains(st.Reason, "shop.example.com") {
		t.Fatalf("status %+v", st)
	}
	// Another certificate on the name does not count.
	e.served["shop.example.com"] = makeCert(t, "shop.example.com", 1001, e.clock.Add(time.Hour)).sum
	if st := e.step(); st.Ready {
		t.Fatalf("ready with another certificate: %+v", st)
	}
	e.served["shop.example.com"] = c.sum
	if st := e.step(); !st.Ready {
		t.Fatalf("status %+v", st)
	}
	// The check runs again after TLSCheckEvery: a certificate that is no
	// longer served withdraws readiness.
	delete(e.served, "shop.example.com")
	e.clock = e.clock.Add(DefaultTLSCheckEvery)
	if st := e.step(); st.Ready {
		t.Fatalf("still ready: %+v", st)
	}
}

func TestCertificateOnlyChangeLoadsAgain(t *testing.T) {
	e, c := setup(t)
	e.served["shop.example.com"] = c.sum
	e.step()
	first := stageDirs(t, e.dir)
	c2 := makeCert(t, "shop.example.com", 2002, e.clock.Add(90*24*time.Hour))
	e.write("certs/shop.example.com.pem", c2.pem)
	e.write("certs/generation", []byte("6"))
	st := e.step()
	if len(e.admin.loads) != 2 {
		t.Fatalf("loads %d", len(e.admin.loads))
	}
	if st.Ready || hostState(st, "shop.example.com").Serial != "2002" {
		t.Fatalf("ready with the old certificate: %+v", st)
	}
	e.served["shop.example.com"] = c2.sum
	if st := e.step(); !st.Ready || st.AppliedCertGeneration != 6 {
		t.Fatalf("status %+v", st)
	}
	second := stageDirs(t, e.dir)
	if len(second) != 1 || second[0] == first[0] {
		t.Fatalf("stage before %v, after %v", first, second)
	}
}

func TestCaddyRestartLoadsAgain(t *testing.T) {
	for name, restart := range map[string]func(f *fakeAdmin){
		// The socket keeps its key, and the applied config is gone.
		"same socket": func(f *fakeAdmin) { f.current = f.startup },
		"new process": func(f *fakeAdmin) { f.restart() },
	} {
		t.Run(name, func(t *testing.T) {
			e, c := setup(t)
			e.served["shop.example.com"] = c.sum
			e.step()
			restart(e.admin)
			st := e.step()
			if len(e.admin.loads) != 2 || !st.Ready || st.RestartWanted {
				t.Fatalf("loads %d status %+v", len(e.admin.loads), st)
			}
		})
	}
}

func TestRefusedDocumentGivesTheMinimalConfig(t *testing.T) {
	for name, doc := range map[string][]byte{
		"other Space":  []byte(`{"apiVersion":"kubehz.cloud/routes/v1","space":"bank","generation":2,"routes":[]}`),
		"file handler": []byte(`{"apiVersion":"kubehz.cloud/routes/v1","space":"shop","generation":2,"routes":[],"handler":"file_server"}`),
		"not JSON":     []byte(`{`),
	} {
		t.Run(name, func(t *testing.T) {
			e, c := setup(t)
			e.served["shop.example.com"] = c.sum
			e.step()
			e.write(filepath.Join("config", RoutesKey), doc)
			st := e.step()
			if st.Ready || st.Config != ConfigMinimal || !strings.Contains(st.Reason, "refused") {
				t.Fatalf("status %+v", st)
			}
			cfg := e.admin.current
			if bytes.Contains(cfg, []byte("reverse_proxy")) || bytes.Contains(cfg, []byte(`"tls"`)) {
				t.Fatalf("the minimal config has routes or TLS: %s", cfg)
			}
			if !bytes.Contains(cfg, []byte(testThumbprint)) {
				t.Fatal("the minimal config has no challenge answer")
			}
			if len(stageDirs(t, e.dir)) != 0 {
				t.Fatalf("stage %v", stageDirs(t, e.dir))
			}
		})
	}
	t.Run("not mounted", func(t *testing.T) {
		e, _ := setup(t)
		e.remove(filepath.Join("config", RoutesKey))
		if st := e.step(); st.Ready || st.Config != ConfigMinimal {
			t.Fatalf("status %+v", st)
		}
	})
}

func TestARouteIsDroppedAlone(t *testing.T) {
	e, c := setup(t)
	e.served["shop.example.com"] = c.sum
	bad := route("app.kubehz.cloud", "/")
	e.routes(3, route("shop.example.com", "/"), bad)
	st := e.step()
	if !st.Ready || len(st.Dropped) != 1 || st.Dropped[0].Host != "app.kubehz.cloud" {
		t.Fatalf("status %+v", st)
	}
	if bytes.Contains(e.admin.current, []byte("app.kubehz.cloud")) {
		t.Fatal("the dropped route is in the config")
	}
}

func TestRefusedConfigFallsBackAndRetries(t *testing.T) {
	e, c := setup(t)
	e.served["shop.example.com"] = c.sum
	e.admin.refuse = refuseFull
	st := e.step()
	if st.Ready || st.Config != ConfigMinimal || !strings.Contains(st.Reason, "refused") {
		t.Fatalf("status %+v", st)
	}
	if bytes.Contains(e.admin.current, []byte("reverse_proxy")) {
		t.Fatal("caddy runs the refused config")
	}
	// No retry before the backoff.
	attempts := func() int { return len(e.admin.loads) }
	before := attempts()
	e.step()
	if attempts() != before {
		t.Fatal("retried before the backoff")
	}
	// The retry after the backoff, without a new input.
	e.admin.refuse = nil
	e.clock = e.clock.Add(time.Second)
	st = e.step()
	if !st.Ready || st.Config != ConfigFull {
		t.Fatalf("status %+v", st)
	}
}

func TestBackoffGrowsToTheLimit(t *testing.T) {
	e, _ := setup(t)
	e.admin.refuse = refuseFull
	var waits []time.Duration
	for i := 0; i < 12; i++ {
		e.step()
		waits = append(waits, e.s.nextTry.Sub(e.clock))
		e.clock = e.s.nextTry
	}
	want := []time.Duration{1, 2, 4, 8, 16, 32, 64, 128, 256, 300, 300, 300}
	for i := range want {
		if waits[i] != want[i]*time.Second {
			t.Fatalf("waits %v", waits)
		}
	}
}

func TestRefusedMinimalStopsCaddy(t *testing.T) {
	e, _ := setup(t)
	e.admin.refuse = refuseAll
	st := e.step()
	if e.admin.stops != 1 || st.Ready || st.Config != ConfigNone {
		t.Fatalf("stops %d status %+v", e.admin.stops, st)
	}
	// A refused document gives the minimal config: a refusal of that one
	// stops Caddy too.
	e2, _ := setup(t)
	e2.write(filepath.Join("config", RoutesKey), []byte(`{`))
	e2.admin.refuse = refuseAll
	if st := e2.step(); e2.admin.stops != 1 || st.Ready {
		t.Fatalf("stops %d status %+v", e2.admin.stops, st)
	}
}

// TestAdminDownWaitsForAnAnswer: a load without answer can still change
// Caddy's config, so the sidecar sends no other load until the admin
// socket answers. Then it finds out what Caddy runs and loads at once.
func TestAdminDownWaitsForAnAnswer(t *testing.T) {
	e, c := setup(t)
	e.served["shop.example.com"] = c.sum
	e.admin.down = true
	for i := 0; i < 5; i++ {
		if st := e.step(); st.Ready {
			t.Fatalf("ready without caddy: %+v", st)
		}
		if e.admin.attempts != 1 {
			t.Fatalf("loads %d while the first has no answer", e.admin.attempts)
		}
		e.clock = e.clock.Add(DefaultPoll)
	}
	e.admin.down = false
	if st := e.step(); !st.Ready || e.admin.attempts != 2 {
		t.Fatalf("loads %d status %+v", e.admin.attempts, st)
	}
}

// TestNoThumbprintGivesTheMinimalConfig: the operator writes the thumbprint
// before the proxy starts, so a Secret without a valid one is a fault.
func TestNoThumbprintGivesTheMinimalConfig(t *testing.T) {
	for name, tp := range map[string][]byte{"missing": nil, "bad": []byte("short")} {
		t.Run(name, func(t *testing.T) {
			e, c := setup(t)
			e.served["shop.example.com"] = c.sum
			if tp == nil {
				e.remove("certs/thumbprint")
			} else {
				e.write("certs/thumbprint", tp)
			}
			st := e.step()
			if st.Ready || st.Config != ConfigMinimal || !strings.Contains(st.Reason, "thumbprint") || strings.Contains(st.Reason, "short") {
				t.Fatalf("status %+v", st)
			}
			cfg := e.admin.current
			if bytes.Contains(cfg, []byte("http.regexp.acme")) || bytes.Contains(cfg, []byte("reverse_proxy")) || bytes.Contains(cfg, []byte(`"tls"`)) {
				t.Fatalf("config: %s", cfg)
			}
		})
	}
	t.Run("no certificate Secret", func(t *testing.T) {
		e, _ := setup(t)
		if err := os.RemoveAll(filepath.Join(e.dir, "certs")); err != nil {
			t.Fatal(err)
		}
		st := e.step()
		if st.Ready || st.Config != ConfigMinimal || !strings.Contains(st.Reason, "not mounted") || bytes.Contains(e.admin.current, []byte("reverse_proxy")) {
			t.Fatalf("status %+v", st)
		}
	})
}

// splitPEM returns the certificate part and the key part of a test file.
func splitPEM(t *testing.T, c testCert) ([]byte, []byte) {
	t.Helper()
	i := bytes.Index(c.pem, []byte("-----BEGIN PRIVATE KEY"))
	if i < 0 {
		t.Fatal("no key in the test file")
	}
	return c.pem[:i], c.pem[i:]
}

func TestUnusableCertificateFiles(t *testing.T) {
	e, c := setup(t)
	e.served["shop.example.com"] = c.sum
	other := makeCert(t, "other.example.com", 5, e.clock.Add(time.Hour))
	mine := makeCert(t, "new.example.com", 6, e.clock.Add(time.Hour))
	mineCert, _ := splitPEM(t, mine)
	_, procB := splitPEM(t, other)
	// Each name of a certificate is a name that Caddy can serve it for.
	moreNames := makeCert(t, "new.example.com", 7, e.clock.Add(time.Hour), "shop.example.com")
	otherCN := makeCertWith(t, "new.example.com", 8, func(c *x509.Certificate) { c.Subject.CommonName = "shop.example.com" })
	wildcard := makeCertWith(t, "new.example.com", 9, func(c *x509.Certificate) { c.DNSNames = []string{"*.example.com"} })
	ipName := makeCertWith(t, "new.example.com", 10, func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.ParseIP("10.96.0.10")} })
	cases := map[string][]byte{
		"wrong host":        other.pem,
		"other names too":   moreNames.pem,
		"other common name": otherCN.pem,
		"wildcard":          wildcard.pem,
		"an IP name":        ipName.pem,
		"no key":            mineCert,
		"key mismatch":      append(append([]byte{}, mineCert...), procB...),
		"two keys":          append(append([]byte{}, mine.pem...), procB...),
		"garbage":           []byte("not a certificate"),
		"text after PEM":    append(append([]byte{}, mine.pem...), []byte("trailing")...),
		"other block":       append(append([]byte{}, mine.pem...), pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: []byte{1}})...),
	}
	for name, b := range cases {
		t.Run(name, func(t *testing.T) {
			e.write("certs/new.example.com.pem", b)
			st := e.step()
			h := hostState(st, "new.example.com")
			if h.TLS != TLSInvalid || h.Message == "" {
				t.Fatalf("new %+v", h)
			}
			// The host gets no HTTPS, its HTTP routes redirect, and
			// readiness does not wait for it.
			if !st.Ready {
				t.Fatalf("status %+v", st)
			}
			if bytes.Count(e.admin.current, []byte(`"new.example.com"`)) != 1 {
				t.Fatalf("the host has HTTPS: %s", e.admin.current)
			}
			if !bytes.Contains(e.admin.current, []byte(`"https://new.example.com{http.request.uri}"`)) ||
				bytes.Count(e.admin.current, []byte(`"handler":"reverse_proxy"`)) != 1 {
				t.Fatalf("the host falls back to plain HTTP: %s", e.admin.current)
			}
		})
	}
	// The valid file then gives the host HTTPS.
	e.write("certs/new.example.com.pem", mine.pem)
	e.served["new.example.com"] = mine.sum
	st := e.step()
	if !st.Ready || hostState(st, "new.example.com").TLS != TLSServing {
		t.Fatalf("status %+v", st)
	}
}

// TestUnreadableInputsGiveTheMinimalConfig serves a full config, then makes
// a fault, and checks that Caddy gets the minimal config.
func TestUnreadableInputsGiveTheMinimalConfig(t *testing.T) {
	cases := map[string]func(e *env){
		"routes file too large": func(e *env) {
			e.write(filepath.Join("config", RoutesKey), bytes.Repeat([]byte(" "), routes.MaxDocumentBytes+1))
		},
		"routes file is a folder": func(e *env) {
			e.remove(filepath.Join("config", RoutesKey))
			if err := os.Mkdir(filepath.Join(e.dir, "config", RoutesKey), 0o755); err != nil {
				e.t.Fatal(err)
			}
		},
		"bad certificate generation": func(e *env) { e.write("certs/generation", []byte("five")) },
		// A certificate file that cannot be read is a fault of the inputs,
		// not an unusable certificate of one host.
		"certificate file is a folder": func(e *env) {
			e.remove("certs/shop.example.com.pem")
			if err := os.Mkdir(filepath.Join(e.dir, "certs", "shop.example.com.pem"), 0o755); err != nil {
				e.t.Fatal(err)
			}
		},
		"certificate file too large": func(e *env) {
			e.write("certs/shop.example.com.pem", bytes.Repeat([]byte("A"), maxInputFileBytes+1))
		},
		"certificate file is a link": func(e *env) {
			e.remove("certs/shop.example.com.pem")
			if err := os.Symlink("thumbprint", filepath.Join(e.dir, "certs", "shop.example.com.pem")); err != nil {
				e.t.Fatal(err)
			}
		},
		"dangling key link": func(e *env) {
			e.remove("certs/thumbprint")
			if err := os.Symlink("missing", filepath.Join(e.dir, "certs", "thumbprint")); err != nil {
				e.t.Fatal(err)
			}
		},
	}
	for name, fault := range cases {
		t.Run(name, func(t *testing.T) {
			e, c := setup(t)
			e.served["shop.example.com"] = c.sum
			if st := e.step(); !st.Ready {
				t.Fatalf("status %+v", st)
			}
			fault(e)
			st := e.step()
			if st.Ready || st.Config != ConfigMinimal {
				t.Fatalf("status %+v", st)
			}
			// A reason names the key and the kind of fault, not a value.
			if strings.Contains(st.Reason, "five") {
				t.Fatalf("the reason has the value: %q", st.Reason)
			}
			if bytes.Contains(e.admin.current, []byte("reverse_proxy")) || bytes.Contains(e.admin.current, []byte(`"tls"`)) {
				t.Fatalf("caddy keeps routes: %s", e.admin.current)
			}
		})
	}
}

func TestStageFailureGivesTheMinimalConfig(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write a read-only folder")
	}
	e, c := setup(t)
	e.served["shop.example.com"] = c.sum
	e.step()
	stage := filepath.Join(e.dir, "stage")
	// A new certificate needs a new stage folder, which cannot be made.
	c2 := makeCert(t, "shop.example.com", 3003, e.clock.Add(time.Hour))
	e.write("certs/shop.example.com.pem", c2.pem)
	if err := os.Chmod(stage, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(stage, 0o755) })
	st := e.step()
	if st.Ready || st.Config != ConfigMinimal || !strings.Contains(st.Reason, "staged") {
		t.Fatalf("status %+v", st)
	}
	if err := os.Chmod(stage, 0o755); err != nil {
		t.Fatal(err)
	}
	e.served["shop.example.com"] = c2.sum
	e.clock = e.clock.Add(time.Second)
	if st := e.step(); !st.Ready || st.Config != ConfigFull {
		t.Fatalf("status %+v", st)
	}
}

func TestStageKeepsTheGroupBit(t *testing.T) {
	e, c := setup(t)
	e.served["shop.example.com"] = c.sum
	stage := filepath.Join(e.dir, "stage")
	if err := os.Chmod(stage, 0o755|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(stage)
	if err != nil || st.Mode()&os.ModeSetgid == 0 {
		t.Skip("the file system does not keep the set-group-ID bit")
	}
	e.step()
	dirs := stageDirs(t, e.dir)
	if len(dirs) != 1 {
		t.Fatalf("stage %v", dirs)
	}
	sub, err := os.Stat(filepath.Join(stage, dirs[0]))
	if err != nil || sub.Mode()&os.ModeSetgid == 0 || sub.Mode().Perm() != 0o750 {
		t.Fatalf("mode %v %v", sub.Mode(), err)
	}
}

func TestBackendOutsideTheServiceRangeIsDropped(t *testing.T) {
	e, c := setup(t)
	e.served["shop.example.com"] = c.sum
	out := route("new.example.com", "/")
	out.Backend.ClusterIP = "203.0.113.10"
	v6 := route("v6.example.com", "/")
	v6.Backend.ClusterIP = "fd00::5"
	// Plain HTTP, so the route is proxied without a certificate.
	v6.Options.SSLRedirect = false
	e.routes(4, route("shop.example.com", "/"), out, v6)
	st := e.step()
	if !st.Ready || len(st.Dropped) != 1 || st.Dropped[0].Host != "new.example.com" || !strings.Contains(st.Dropped[0].Reason, "203.0.113.10") {
		t.Fatalf("status %+v", st)
	}
	if bytes.Contains(e.admin.current, []byte("203.0.113.10")) {
		t.Fatal("the route to the outside address is in the config")
	}
	if !bytes.Contains(e.admin.current, []byte("[fd00::5]:80")) {
		t.Fatal("the IPv6 route is not in the config")
	}
}

func TestStageFolderPattern(t *testing.T) {
	name := caddycfg.StageFolderName(strings.Repeat("ab", 16))
	if !stageRE.MatchString(name) {
		t.Fatalf("%q does not match the clean-up pattern", name)
	}
}

// TestCertificateOutsideItsValidity: an expired certificate and one that is
// not valid yet are not usable, as a missing one: the host redirects and
// has no TLS listener. When the validity period starts, the sidecar loads
// a config with HTTPS for the host.
func TestCertificateOutsideItsValidity(t *testing.T) {
	e := newEnv(t)
	e.routes(1, route("shop.example.com", "/"), route("new.example.com", "/"))
	e.write("certs/thumbprint", []byte(testThumbprint))
	old := makeCert(t, "shop.example.com", 9, e.clock.Add(-time.Minute))
	soon := makeCertWindow(t, "new.example.com", 10, e.clock.Add(time.Hour), e.clock.Add(48*time.Hour))
	e.write("certs/shop.example.com.pem", old.pem)
	e.write("certs/new.example.com.pem", soon.pem)
	e.served["shop.example.com"] = old.sum
	e.served["new.example.com"] = soon.sum
	st := e.step()
	shop, nw := hostState(st, "shop.example.com"), hostState(st, "new.example.com")
	if !st.Ready || shop.TLS != TLSInvalid || !strings.Contains(shop.Message, "expired") ||
		nw.TLS != TLSInvalid || !strings.Contains(nw.Message, "not valid yet") {
		t.Fatalf("status %+v", st)
	}
	cfg := e.admin.current
	if bytes.Contains(cfg, []byte(`"tls"`)) || !bytes.Contains(cfg, []byte(`"https://shop.example.com{http.request.uri}"`)) ||
		!bytes.Contains(cfg, []byte(`"https://new.example.com{http.request.uri}"`)) || len(stageDirs(t, e.dir)) != 1 {
		t.Fatalf("config: %s", cfg)
	}
	e.clock = e.clock.Add(time.Hour)
	st = e.step()
	if !st.Ready || hostState(st, "new.example.com").TLS != TLSServing || len(e.admin.loads) != 2 ||
		!bytes.Contains(e.admin.current, []byte(`"sni":["new.example.com"]`)) {
		t.Fatalf("loads %d status %+v", len(e.admin.loads), st)
	}
}

// secretVolume writes files the way the kubelet does: a timestamped folder,
// the "..data" link to it, and one link per key.
func secretVolume(t *testing.T, dir string, files map[string][]byte, version string) {
	t.Helper()
	swapVolume(t, dir, files, version)
	for k := range files {
		link := filepath.Join(dir, k)
		if _, err := os.Lstat(link); err == nil {
			continue
		}
		if err := os.Symlink(filepath.Join("..data", k), link); err != nil {
			t.Fatal(err)
		}
	}
}

// swapVolume writes a new generation folder and swaps "..data" to it, as
// the kubelet does before it changes the links of the keys.
func swapVolume(t *testing.T, dir string, files map[string][]byte, version string) {
	t.Helper()
	ts := filepath.Join(dir, "..2026_11_26_12_00_00."+version)
	if err := os.Mkdir(ts, 0o755); err != nil {
		t.Fatal(err)
	}
	for k, v := range files {
		if err := os.WriteFile(filepath.Join(ts, k), v, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	tmp := filepath.Join(dir, "..data_tmp")
	if err := os.Symlink(filepath.Base(ts), tmp); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(dir, "..data")); err != nil {
		t.Fatal(err)
	}
}

func TestSecretVolumeLayout(t *testing.T) {
	e := newEnv(t)
	if err := os.RemoveAll(filepath.Join(e.dir, "certs")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(e.dir, "certs"), 0o755); err != nil {
		t.Fatal(err)
	}
	e.routes(1, route("shop.example.com", "/"))
	c := makeCert(t, "shop.example.com", 11, e.clock.Add(time.Hour))
	secretVolume(t, filepath.Join(e.dir, "certs"), map[string][]byte{
		"thumbprint": []byte(testThumbprint), "generation": []byte("1"), "shop.example.com.pem": c.pem,
	}, "1")
	e.served["shop.example.com"] = c.sum
	st := e.step()
	if !st.Ready || hostState(st, "shop.example.com").Serial != "11" {
		t.Fatalf("status %+v", st)
	}

	// A read that sees the link change starts again, in the new folder.
	var roots []string
	err := readSnapshot(filepath.Join(e.dir, "certs"), func(root string) error {
		roots = append(roots, root)
		if len(roots) == 1 {
			secretVolume(t, filepath.Join(e.dir, "certs"), map[string][]byte{"generation": []byte("2")}, "2")
		}
		return nil
	})
	if err != nil || len(roots) != 2 || roots[0] == roots[1] || !strings.HasSuffix(roots[1], ".2") {
		t.Fatalf("roots %v err %v", roots, err)
	}
}

// TestReadsTheGenerationFolder: the kubelet swaps "..data" first and
// changes the public links of the keys after it. The sidecar reads the
// generation folder, so a new key counts at once, and a removed key does
// not count while its public link is still there.
func TestReadsTheGenerationFolder(t *testing.T) {
	e := newEnv(t)
	certs := filepath.Join(e.dir, "certs")
	e.routes(1, route("shop.example.com", "/"), route("new.example.com", "/"))
	c := makeCert(t, "shop.example.com", 21, e.clock.Add(time.Hour))
	secretVolume(t, certs, map[string][]byte{
		"thumbprint": []byte(testThumbprint), "generation": []byte("1"), "shop.example.com.pem": c.pem,
	}, "1")
	e.served["shop.example.com"] = c.sum
	if st := e.step(); !st.Ready {
		t.Fatalf("status %+v", st)
	}
	n := makeCert(t, "new.example.com", 22, e.clock.Add(time.Hour))
	swapVolume(t, certs, map[string][]byte{
		"thumbprint": []byte(testThumbprint), "generation": []byte("2"), "new.example.com.pem": n.pem,
	}, "2")
	if _, err := os.Lstat(filepath.Join(certs, "new.example.com.pem")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the public link of the new key: %v", err)
	}
	e.served["new.example.com"] = n.sum
	st := e.step()
	if !st.Ready || st.CertGeneration != 2 || hostState(st, "new.example.com").TLS != TLSServing ||
		hostState(st, "shop.example.com").TLS != TLSPending {
		t.Fatalf("status %+v", st)
	}
}

func TestHandler(t *testing.T) {
	e, c := setup(t)
	srv := httptest.NewServer(e.s.Handler())
	defer srv.Close()
	get := func(path string) (int, string) {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	// The bodies say only up or down.
	for _, c := range []struct {
		path string
		code int
		body string
	}{
		{"/readyz", http.StatusServiceUnavailable, "not ready\n"},
		{"/healthz", http.StatusOK, "ok\n"},
		{"/caddy-livez", http.StatusOK, "ok\n"},
		{"/status", http.StatusNotFound, ""},
	} {
		if code, body := get(c.path); code != c.code || (c.body != "" && body != c.body) {
			t.Errorf("%s: %d %q", c.path, code, body)
		}
	}
	e.served["shop.example.com"] = c.sum
	st := e.step()
	if code, body := get("/readyz"); code != http.StatusOK || body != "ok\n" {
		t.Fatalf("readyz %d %q", code, body)
	}
	// Ready ends with the status, also when no step runs.
	e.clock = st.ReadyUntil
	if code, _ := get("/readyz"); code != http.StatusServiceUnavailable {
		t.Fatalf("readyz after the end of the status: %d", code)
	}
}

func TestNewChecksTheSetup(t *testing.T) {
	good := Config{Space: "shop", RoutesFile: "/r", CertsDir: "/c", StageDir: "/s", Layout: caddycfg.DefaultLayout(),
		ServiceCIDRs: []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12")}}
	if _, err := newSidecar(good, &fakeAdmin{}); err != nil {
		t.Fatal(err)
	}
	for _, f := range []func(*Config){
		func(c *Config) { c.Space = "" },
		func(c *Config) { c.Space = "Shop" },
		func(c *Config) { c.RoutesFile = "" },
		func(c *Config) { c.CertsDir = "" },
		func(c *Config) { c.StageDir = "" },
		func(c *Config) { c.StageDir = "/" + strings.Repeat("s", caddycfg.MaxLayoutPath) },
		func(c *Config) { c.StageDir = "/s\x01" },
		func(c *Config) { c.StageDir = "/s t" },
		func(c *Config) { c.ServiceCIDRs = nil },
		func(c *Config) { c.ServiceCIDRs = []netip.Prefix{netip.MustParsePrefix("10.96.0.1/12")} },
		func(c *Config) { c.ServiceCIDRs = []netip.Prefix{{}} },
		func(c *Config) { c.Layout.AdminSocket = "relative.sock" },
	} {
		c := good
		f(&c)
		if _, err := newSidecar(c, &fakeAdmin{}); err == nil {
			t.Errorf("accepted %+v", c)
		}
	}
}

// TestNewReadsTheKeyOfTheAdmin: the loop of the sidecar and its admin
// client read the key of the process from one file.
func TestNewReadsTheKeyOfTheAdmin(t *testing.T) {
	dir := t.TempDir()
	inc := filepath.Join(dir, "caddy-incarnation")
	cfg := Config{Space: "shop", RoutesFile: "/r", CertsDir: "/c", StageDir: "/s", Layout: caddycfg.DefaultLayout(),
		ServiceCIDRs: []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12")}}
	s, err := New(cfg, NewAdmin(filepath.Join(dir, "admin.sock"), inc))
	if err != nil {
		t.Fatal(err)
	}
	if k, err := s.instance(); k != "" || !errors.Is(err, errNoKeyFile) {
		t.Fatalf("key %q without a file: %v", k, err)
	}
	writeKey(t, inc, procA)
	if k, err := s.instance(); k != procA || err != nil {
		t.Fatalf("key %q: %v", k, err)
	}
}

func TestAdminRequests(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "a.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	type seen struct {
		method, path, ctype, cache string
		body                       []byte
	}
	var mu sync.Mutex
	var got []seen
	requests := func() []seen {
		mu.Lock()
		defer mu.Unlock()
		return append([]seen(nil), got...)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, seen{r.Method, r.URL.Path, r.Header.Get("Content-Type"), r.Header.Get("Cache-Control"), b})
		mu.Unlock()
		switch r.URL.Path {
		case "/id/slow":
			// Caddy is busy: no answer before the client gives up.
			<-r.Context().Done()
		case "/id/kubehz-g1-http":
			_, _ = w.Write([]byte(`{}`))
		case "/id/kubehz-g2-http":
			http.Error(w, `{"error":"unknown object ID"}`, http.StatusNotFound)
		case "/load":
			if bytes.Contains(b, []byte("bad")) {
				http.Error(w, `{"error":"loading config: bad"}`, http.StatusBadRequest)
			}
		}
	}), ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	inc := filepath.Join(t.TempDir(), "incarnation")
	writeKey(t, inc, procA)
	a := NewAdmin(sock, inc)
	ctx := withProcessKey(context.Background(), procA)
	if err := a.Load(ctx, []byte(`{"ok":1}`)); err != nil {
		t.Fatal(err)
	}
	var refused *RefusalError
	// The error has the status only: the body of Caddy's answer goes to no
	// log and no status.
	if err := a.Load(ctx, []byte(`"bad"`)); !errors.As(err, &refused) || refused.Status != 400 || strings.Contains(err.Error(), "bad") {
		t.Fatalf("err %v", err)
	}
	if ok, err := a.HasID(ctx, "kubehz-g1-http"); !ok || err != nil {
		t.Fatalf("has g1: %t %v", ok, err)
	}
	if ok, err := a.HasID(ctx, "kubehz-g2-http"); ok || err != nil {
		t.Fatalf("has g2: %t %v", ok, err)
	}
	if err := a.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	reqs := requests()
	if reqs[0].method != http.MethodPost || reqs[0].path != "/load" || reqs[0].ctype != "application/json" ||
		reqs[0].cache != "must-revalidate" || string(reqs[0].body) != `{"ok":1}` {
		t.Fatalf("load request %+v", reqs[0])
	}
	last := reqs[len(reqs)-1]
	if last.method != http.MethodPost || last.path != "/stop" {
		t.Fatalf("stop request %+v", last)
	}
	if err := NewAdmin(filepath.Join(t.TempDir(), "none.sock"), inc).Load(ctx, nil); err == nil || errors.As(err, &refused) || isRefusal(err) {
		t.Fatalf("a missing socket gave %v", err)
	}
	// A config over the limit is not sent, and it counts as a refusal.
	n := len(requests())
	if err := a.Load(ctx, make([]byte, caddycfg.MaxRenderedBytes+1)); !errors.Is(err, ErrConfigTooLarge) || !isRefusal(err) || len(requests()) != n {
		t.Fatalf("err %v, requests %d", err, len(requests())-n)
	}
	if err := a.Load(ctx, make([]byte, caddycfg.MaxRenderedBytes)); errors.Is(err, ErrConfigTooLarge) {
		t.Fatalf("a config at the limit gave %v", err)
	}
	// A request that gets no answer ends at its own deadline, also when
	// the caller gives none.
	a.queryTimeout = 200 * time.Millisecond
	start := time.Now()
	if ok, err := a.HasID(ctx, "slow"); ok || err == nil || isRefusal(err) {
		t.Fatalf("slow: %t %v", ok, err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("the ID check took %s", d)
	}
}

// TestAdminLimits: the request deadlines that the bound of /caddy-livez
// counts on.
func TestAdminLimits(t *testing.T) {
	a := NewAdmin("/x.sock", "/x.key")
	if a.loadTimeout != 5*time.Second || a.queryTimeout != time.Second || dialTimeout != time.Second || a.client.Timeout != 0 {
		t.Fatalf("limits %s %s %s %s", a.loadTimeout, a.queryTimeout, dialTimeout, a.client.Timeout)
	}
	// A kept connection would skip the key check of the dial.
	if tr, ok := a.client.Transport.(*http.Transport); !ok || !tr.DisableKeepAlives {
		t.Fatal("the admin client keeps its connections")
	}
}

// TestCertificateFaultKeepsTheRedirect: a certificate that is missing or
// unusable gives the same config. HTTP redirects to HTTPS, and the host has
// no TLS listener. The loss of a served certificate never turns on plain
// HTTP.
func TestCertificateFaultKeepsTheRedirect(t *testing.T) {
	e, c := setup(t)
	e.served["shop.example.com"] = c.sum
	if st := e.step(); !st.Ready {
		t.Fatalf("status %+v", st)
	}
	// Missing to unusable, and the generation does not change.
	e.write("certs/new.example.com.pem", []byte("not a certificate"))
	st := e.step()
	if !st.Ready || hostState(st, "new.example.com").TLS != TLSInvalid || len(e.admin.loads) != 1 {
		t.Fatalf("loads %d status %+v", len(e.admin.loads), st)
	}
	// The served certificate becomes unusable, and the generation does not
	// change: the host loses HTTPS, and HTTP still redirects.
	e.write("certs/shop.example.com.pem", []byte("not a certificate"))
	st = e.step()
	cfg := e.admin.current
	if len(e.admin.loads) != 2 || hostState(st, "shop.example.com").TLS != TLSInvalid {
		t.Fatalf("loads %d status %+v", len(e.admin.loads), st)
	}
	if bytes.Contains(cfg, []byte(`"tls"`)) || bytes.Contains(cfg, []byte("reverse_proxy")) ||
		!bytes.Contains(cfg, []byte(`"https://shop.example.com{http.request.uri}"`)) {
		t.Fatalf("config: %s", cfg)
	}
}

// TestCertificateChangeWithTheSameGeneration: the config name covers the
// staged files, so a new file is loaded also when the generation does not
// change.
func TestCertificateChangeWithTheSameGeneration(t *testing.T) {
	e, c := setup(t)
	e.served["shop.example.com"] = c.sum
	e.step()
	first := stageDirs(t, e.dir)
	c2 := makeCert(t, "shop.example.com", 2002, e.clock.Add(90*24*time.Hour))
	e.write("certs/shop.example.com.pem", c2.pem)
	st := e.step()
	if len(e.admin.loads) != 2 || st.Ready || st.AppliedCertGeneration != 5 || hostState(st, "shop.example.com").Serial != "2002" {
		t.Fatalf("loads %d status %+v", len(e.admin.loads), st)
	}
	second := stageDirs(t, e.dir)
	if len(second) != 1 || second[0] == first[0] {
		t.Fatalf("stage before %v, after %v", first, second)
	}
	b, err := os.ReadFile(filepath.Join(e.dir, "stage", second[0], "shop.example.com.pem"))
	if err != nil || !bytes.Equal(b, c2.pem) {
		t.Fatalf("staged file: %v", err)
	}
}

func (e *env) livez() int {
	rec := httptest.NewRecorder()
	e.s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/caddy-livez", nil))
	return rec.Code
}

// TestStopNotConfirmed: a stop that gets no answer leaves Caddy on a config
// that the sidecar does not know. The status says so, the sidecar asks
// again at each poll, and /caddy-livez fails after RestartAfter.
func TestStopNotConfirmed(t *testing.T) {
	e, c := setup(t)
	e.served["shop.example.com"] = c.sum
	if st := e.step(); !st.Ready {
		t.Fatalf("status %+v", st)
	}
	full := e.admin.current
	t0 := e.clock
	// A refused document gives the minimal config. Caddy refuses it, and
	// the stop gets no answer.
	e.write(filepath.Join("config", RoutesKey), []byte(`{`))
	e.admin.refuse = refuseAll
	e.admin.stopErr = errors.New("EOF")
	st := e.step()
	if st.Ready || st.Config != ConfigFull || st.RestartWanted || !strings.Contains(st.Reason, "not confirmed") || e.admin.stops != 1 {
		t.Fatalf("stops %d status %+v", e.admin.stops, st)
	}
	polls := 0
	for e.clock.Sub(t0) < 30*time.Second {
		e.clock = e.clock.Add(DefaultPoll)
		polls++
		st = e.step()
		want := e.clock.Sub(t0) >= DefaultRestartAfter
		if st.Ready || st.RestartWanted != want || (e.livez() == http.StatusServiceUnavailable) != want ||
			!strings.Contains(st.Reason, "not confirmed") {
			t.Fatalf("after %s: status %+v", e.clock.Sub(t0), st)
		}
	}
	if !bytes.Equal(e.admin.current, full) || e.admin.stops != 1+polls {
		t.Fatalf("stops %d after %d polls", e.admin.stops, polls)
	}
	// Caddy restarts on its startup config: that confirms the stop, and
	// the sidecar does not stop the new Caddy.
	startup, err := caddycfg.Startup(e.s.cfg.Layout)
	if err != nil {
		t.Fatal(err)
	}
	e.admin.current = startup
	e.admin.refuse = nil
	e.admin.stopErr = nil
	stops := e.admin.stops
	e.clock = e.clock.Add(DefaultPoll)
	st = e.step()
	if st.RestartWanted || st.Config != ConfigMinimal || e.livez() != http.StatusOK || e.admin.stops != stops {
		t.Fatalf("stops %d status %+v", e.admin.stops-stops, st)
	}
}

// TestUnconfirmedLoadFailsLiveness: a load that the admin socket does not
// answer fails /caddy-livez after RestartAfter. Without a necessary change,
// a socket that does not answer only withdraws readiness.
func TestUnconfirmedLoadFailsLiveness(t *testing.T) {
	e, c := setup(t)
	e.served["shop.example.com"] = c.sum
	e.step()
	e.admin.down = true
	t0 := e.clock
	for e.clock.Sub(t0) < 60*time.Second {
		e.clock = e.clock.Add(DefaultPoll)
		if st := e.step(); st.Ready || st.RestartWanted {
			t.Fatalf("no change: status %+v", st)
		}
	}
	e.routes(2, route("shop.example.com", "/"))
	t1 := e.clock
	for e.clock.Sub(t1) <= DefaultRestartAfter {
		st := e.step()
		if want := e.clock.Sub(t1) >= DefaultRestartAfter; st.Ready || st.RestartWanted != want {
			t.Fatalf("after %s: status %+v", e.clock.Sub(t1), st)
		}
		e.clock = e.clock.Add(DefaultPoll)
	}
	e.admin.down = false
	if st := e.step(); !st.Ready || st.RestartWanted || st.AppliedGeneration != 2 {
		t.Fatalf("status %+v", st)
	}
}

// TestRevertedInputsClearTheChange: a load that did not reach Caddy, and
// then the inputs go back to the config that Caddy runs. Caddy confirms
// that config, so no change is pending, and Caddy does not restart. (A load
// without an answer is different: TestLateLoadStaysUnsure.)
func TestRevertedInputsClearTheChange(t *testing.T) {
	e, c := setup(t)
	e.served["shop.example.com"] = c.sum
	e.step()
	e.admin.connRefused = true
	e.routes(2, route("shop.example.com", "/"))
	e.step()
	e.routes(1, route("shop.example.com", "/"), route("new.example.com", "/"))
	e.admin.connRefused = false
	t0 := e.clock
	for e.clock.Sub(t0) < 60*time.Second {
		e.clock = e.clock.Add(DefaultPoll)
		if st := e.step(); !st.Ready || st.RestartWanted || st.AppliedGeneration != 1 {
			t.Fatalf("after %s: status %+v", e.clock.Sub(t0), st)
		}
	}
	if len(e.admin.loads) != 1 {
		t.Fatalf("loads %d", len(e.admin.loads))
	}
}

// TestRefusalWithAFallbackNeedsNoRestart: Caddy confirms the minimal
// config, so a refused full config is not a reason to restart it.
func TestRefusalWithAFallbackNeedsNoRestart(t *testing.T) {
	e, _ := setup(t)
	e.admin.refuse = refuseFull
	t0 := e.clock
	for e.clock.Sub(t0) < 60*time.Second {
		if st := e.step(); st.RestartWanted || st.Config != ConfigMinimal {
			t.Fatalf("status %+v", st)
		}
		e.clock = e.clock.Add(DefaultPoll)
	}
}

func TestReadinessEndsBeforeALoad(t *testing.T) {
	e, c := setup(t)
	e.served["shop.example.com"] = c.sum
	if st := e.step(); !st.Ready {
		t.Fatalf("status %+v", st)
	}
	calls := 0
	e.admin.loadHook = func() {
		calls++
		if e.s.Status().Ready || e.s.Ready(e.clock) {
			t.Error("ready while a load runs")
		}
	}
	e.routes(2, route("shop.example.com", "/"))
	e.step()
	if calls != 1 {
		t.Fatalf("loads %d", calls)
	}
}

func TestReadyUntil(t *testing.T) {
	e, c := setup(t)
	e.served["shop.example.com"] = c.sum
	st := e.step()
	// Three polls and one round of TLS checks, for all hosts together.
	want := e.clock.Add(3*DefaultPoll + tlsCheckTimeout)
	if !st.Ready || !st.ReadyUntil.Equal(want) || !e.s.Ready(want.Add(-time.Nanosecond)) || e.s.Ready(want) {
		t.Fatalf("status %+v", st)
	}
	e.write(filepath.Join("config", RoutesKey), []byte(`{`))
	if st := e.step(); st.Ready || !st.ReadyUntil.IsZero() {
		t.Fatalf("status %+v", st)
	}
}

// TestStageModesUnderUmask: the staged files get their mode on the open
// descriptor, so a strict umask does not take the group read away.
func TestStageModesUnderUmask(t *testing.T) {
	old := syscall.Umask(0o077)
	t.Cleanup(func() { syscall.Umask(old) })
	e, c := setup(t)
	e.served["shop.example.com"] = c.sum
	e.step()
	dirs := stageDirs(t, e.dir)
	if len(dirs) != 1 {
		t.Fatalf("stage %v", dirs)
	}
	dir := filepath.Join(e.dir, "stage", dirs[0])
	d, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Stat(filepath.Join(dir, "shop.example.com.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if d.Mode().Perm() != 0o750 || f.Mode().Perm() != stagedFileMode {
		t.Fatalf("folder mode %v, file mode %v", d.Mode(), f.Mode())
	}
}

// TestStageFolderIsVerified: a stage folder of the same name is used again
// only when it has exactly the files of the config.
func TestStageFolderIsVerified(t *testing.T) {
	e, c := setup(t)
	e.served["shop.example.com"] = c.sum
	e.step()
	dirs := stageDirs(t, e.dir)
	dir := filepath.Join(e.dir, "stage", dirs[0])
	file := filepath.Join(dir, "shop.example.com.pem")
	elsewhere := filepath.Join(t.TempDir(), "link")
	cases := []struct {
		name   string
		tamper func() error
	}{
		{"content", func() error { return os.WriteFile(file, []byte("other"), 0o640) }},
		{"mode", func() error { return os.Chmod(file, 0o644) }},
		{"extra file", func() error { return os.WriteFile(filepath.Join(dir, "x.pem"), c.pem, 0o640) }},
		{"folder mode", func() error { return os.Chmod(dir, 0o700) }},
		{"hard link", func() error { return os.Link(file, elsewhere) }},
	}
	// Another group of the sidecar's user, when it has one.
	if groups, err := os.Getgroups(); err == nil {
		for _, g := range groups {
			if g != os.Getegid() {
				type tc = struct {
					name   string
					tamper func() error
				}
				cases = append(cases, tc{"file group", func() error { return os.Chown(file, -1, g) }},
					tc{"folder group", func() error { return os.Chown(dir, -1, g) }})
				break
			}
		}
	}
	for _, tc := range cases {
		if err := tc.tamper(); err != nil {
			t.Fatal(err)
		}
		// Caddy restarts, so the sidecar loads the same config again.
		e.admin.restart()
		st := e.step()
		b, err := os.ReadFile(file)
		info, serr := os.Stat(file)
		d, derr := os.Stat(dir)
		_, xerr := os.Stat(filepath.Join(dir, "x.pem"))
		if !st.Ready || err != nil || !bytes.Equal(b, c.pem) || serr != nil || derr != nil || info.Mode() != stagedFileMode ||
			d.Mode().Perm() != stageFolderMode || !errors.Is(xerr, os.ErrNotExist) || len(stageDirs(t, e.dir)) != 1 {
			t.Fatalf("%s: status %+v, file %v %v %v", tc.name, st, err, serr, derr)
		}
		if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Nlink != 1 || int(st.Gid) != os.Getegid() {
			t.Fatalf("%s: the file was not written again", tc.name)
		}
		if st, ok := d.Sys().(*syscall.Stat_t); !ok || int(st.Gid) != os.Getegid() {
			t.Fatalf("%s: the folder was not written again", tc.name)
		}
	}
	// An untouched folder is used as it is.
	before, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	e.admin.restart()
	e.step()
	after, err := os.Stat(file)
	if err != nil || !os.SameFile(before, after) {
		t.Fatalf("the folder was written again: %v", err)
	}
}

// TestStageFolderKeepsTheGroupBit: a stage folder that lost the
// set-group-ID bit of StageDir is written again.
func TestStageFolderKeepsTheGroupBit(t *testing.T) {
	e, c := setup(t)
	e.served["shop.example.com"] = c.sum
	stage := filepath.Join(e.dir, "stage")
	if err := os.Chmod(stage, 0o755|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(stage); err != nil || st.Mode()&os.ModeSetgid == 0 {
		t.Skip("the file system does not keep the set-group-ID bit")
	}
	e.step()
	dir := filepath.Join(stage, stageDirs(t, e.dir)[0])
	if err := os.Chmod(dir, stageFolderMode); err != nil {
		t.Fatal(err)
	}
	e.admin.restart()
	if st := e.step(); !st.Ready {
		t.Fatalf("status %+v", st)
	}
	sub, err := os.Stat(dir)
	if err != nil || sub.Mode()&os.ModeSetgid == 0 {
		t.Fatalf("mode %v %v", sub.Mode(), err)
	}
}

// TestServedMismatchReloadsOnce: when Caddy serves another leaf than the
// staged certificate for reloadAfter, the sidecar loads the config once
// more, and not again for the same config.
func TestServedMismatchReloadsOnce(t *testing.T) {
	e, c := setup(t)
	e.served["shop.example.com"] = makeCert(t, "shop.example.com", 77, e.clock.Add(time.Hour)).sum
	t0 := e.clock
	for e.clock.Sub(t0) <= 3*reloadAfter {
		if st := e.step(); st.Ready {
			t.Fatalf("ready with another leaf: %+v", st)
		}
		e.clock = e.clock.Add(DefaultPoll)
	}
	if len(e.admin.loads) != 2 {
		t.Fatalf("loads %d", len(e.admin.loads))
	}
	e.served["shop.example.com"] = c.sum
	if st := e.step(); !st.Ready {
		t.Fatalf("status %+v", st)
	}
}

func TestServedLeaf(t *testing.T) {
	c := makeCert(t, "shop.example.com", 77, time.Now().Add(time.Hour))
	pair, err := tls.X509KeyPair(c.pem, c.pem)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if h.ServerName != "shop.example.com" {
				return nil, errors.New("no certificate")
			}
			return &pair, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_ = conn.(*tls.Conn).Handshake()
				_ = conn.Close()
			}()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	sum, err := servedLeaf(ctx, ln.Addr().String(), "shop.example.com")
	if err != nil || sum != c.sum {
		t.Fatalf("sum ok %t err %v", sum == c.sum, err)
	}
	if _, err := servedLeaf(ctx, ln.Addr().String(), "other.example.com"); err == nil {
		t.Fatal("a handshake for an unknown name succeeded")
	}
}

// TestLostLoadAnswerIsAdopted: Caddy takes a load, and its answer is lost.
// The sidecar asks Caddy for the config of that load, takes it as applied
// without another load, and stops the change clock, also after its
// deadline. Ready waits for new TLS checks.
func TestLostLoadAnswerIsAdopted(t *testing.T) {
	e, c := setup(t)
	e.served["shop.example.com"] = c.sum
	if st := e.step(); !st.Ready {
		t.Fatalf("status %+v", st)
	}
	e.admin.lostAnswer = true
	e.routes(2, route("shop.example.com", "/"))
	if st := e.step(); st.Ready || e.admin.attempts != 2 || e.s.pending == nil {
		t.Fatalf("loads %d status %+v", e.admin.attempts, st)
	}
	e.admin.lostAnswer = false
	// The next poll is late: the change clock is past its deadline.
	e.clock = e.clock.Add(DefaultRestartAfter + DefaultPoll)
	if !e.s.RestartWanted(e.clock) {
		t.Fatal("the change clock does not run")
	}
	delete(e.served, "shop.example.com")
	var checks atomic.Int32
	served := e.s.served
	e.s.served = func(ctx context.Context, addr, host string) ([32]byte, error) {
		checks.Add(1)
		return served(ctx, addr, host)
	}
	st := e.step()
	if st.Ready || st.RestartWanted || e.livez() != http.StatusOK || st.AppliedGeneration != 2 || e.admin.attempts != 2 ||
		checks.Load() != 1 || hostState(st, "shop.example.com").TLS != TLSLoading {
		t.Fatalf("loads %d checks %d status %+v", e.admin.attempts, checks.Load(), st)
	}
	e.served["shop.example.com"] = c.sum
	e.clock = e.clock.Add(DefaultPoll)
	if st := e.step(); !st.Ready || st.RestartWanted || e.admin.attempts != 2 {
		t.Fatalf("loads %d status %+v", e.admin.attempts, st)
	}
}

// TestForcedReloadWithoutAnswerLoadsAgain: a load of the running config,
// so that Caddy reads the stage folder again, gets no answer. The marker
// cannot show that Caddy read the files, so the sidecar loads once more.
// Caddy runs an allowed config the whole time, so it does not restart.
func TestForcedReloadWithoutAnswerLoadsAgain(t *testing.T) {
	e, _ := setup(t)
	e.served["shop.example.com"] = makeCert(t, "shop.example.com", 78, e.clock.Add(time.Hour)).sum
	e.step()
	e.admin.lostAnswer = true
	t0 := e.clock
	for e.admin.attempts == 1 {
		if e.clock.Sub(t0) > 2*reloadAfter {
			t.Fatal("no load once more")
		}
		e.clock = e.clock.Add(DefaultPoll)
		if st := e.step(); st.Ready || st.RestartWanted {
			t.Fatalf("status %+v", st)
		}
	}
	e.admin.lostAnswer = false
	e.clock = e.clock.Add(DefaultPoll)
	if st := e.step(); st.RestartWanted || e.admin.attempts != 3 || e.s.forceLoad {
		t.Fatalf("loads %d status %+v", e.admin.attempts, st)
	}
	for range 30 {
		e.clock = e.clock.Add(DefaultPoll)
		if st := e.step(); st.Ready || st.RestartWanted {
			t.Fatalf("status %+v", st)
		}
	}
	if e.admin.attempts != 3 {
		t.Fatalf("loads %d: the forced load repeats", e.admin.attempts)
	}
}

// TestNewCaddyProcessGetsAWindow: the change clock of a Caddy that takes no
// load runs past its deadline, and the kubelet restarts Caddy. The new
// process runs its startup config, which is safe, so the old deadline does
// not end it. It gets its own window of RestartAfter for the first load,
// and a retry does not move the window.
func TestNewCaddyProcessGetsAWindow(t *testing.T) {
	errTimeout := errors.New("context deadline exceeded")
	hang := func(t *testing.T) *env {
		e, c := setup(t)
		e.served["shop.example.com"] = c.sum
		e.step()
		e.admin.loadErr = errTimeout
		e.routes(2, route("shop.example.com", "/"))
		t0 := e.clock
		for e.clock.Sub(t0) < DefaultRestartAfter {
			if st := e.step(); st.RestartWanted {
				t.Fatalf("restart after %s", e.clock.Sub(t0))
			}
			e.clock = e.clock.Add(DefaultPoll)
		}
		if st := e.step(); !st.RestartWanted || e.livez() != http.StatusServiceUnavailable {
			t.Fatalf("status %+v", st)
		}
		return e
	}
	t.Run("a first load of 12 s", func(t *testing.T) {
		e := hang(t)
		// The new process answers until its first load. That load takes
		// 12 s, and no request gets an answer meanwhile.
		e.admin.restart()
		e.admin.loadErr = nil
		e.admin.loadHook = func() {
			e.admin.loadErr, e.admin.hasIDErr = errTimeout, errTimeout
			e.admin.loadHook = nil
		}
		e.clock = e.clock.Add(DefaultPoll)
		t1 := e.clock
		attempts := e.admin.attempts
		for e.clock.Sub(t1) < 12*time.Second {
			if st := e.step(); st.RestartWanted || st.Ready || e.livez() != http.StatusOK {
				t.Fatalf("after %s: status %+v", e.clock.Sub(t1), st)
			}
			e.clock = e.clock.Add(DefaultPoll)
		}
		if e.admin.attempts != attempts+1 {
			t.Fatalf("%d loads to a busy caddy", e.admin.attempts-attempts)
		}
		// Caddy is done with the load.
		e.admin.current = e.admin.tried
		e.admin.loadErr, e.admin.hasIDErr = nil, nil
		if st := e.step(); !st.Ready || st.RestartWanted || st.AppliedGeneration != 2 || e.admin.attempts != attempts+1 {
			t.Fatalf("loads %d status %+v", e.admin.attempts-attempts, st)
		}
		e.clock = e.clock.Add(DefaultRestartAfter)
		if st := e.step(); !st.Ready || st.RestartWanted {
			t.Fatalf("status %+v", st)
		}
	})
	t.Run("no load goes through", func(t *testing.T) {
		e := hang(t)
		e.admin.restart()
		e.clock = e.clock.Add(DefaultPoll)
		t1 := e.clock
		attempts := e.admin.attempts
		for e.clock.Sub(t1) < DefaultRestartAfter {
			if st := e.step(); st.RestartWanted {
				t.Fatalf("after %s: status %+v", e.clock.Sub(t1), st)
			}
			e.clock = e.clock.Add(DefaultPoll)
		}
		if st := e.step(); !st.RestartWanted || e.livez() != http.StatusServiceUnavailable || e.admin.attempts-attempts < 5 {
			t.Fatalf("loads %d status %+v", e.admin.attempts-attempts, st)
		}
	})
}

// TestStopBackoffStartsNoWindow: after a stop of the sidecar, Caddy runs
// its startup config while the sidecar waits for its backoff. That wait is
// the sidecar's choice, so it does not fail /caddy-livez, also when the
// backoff is longer than RestartAfter.
func TestStopBackoffStartsNoWindow(t *testing.T) {
	e, _ := setup(t)
	e.admin.refuse = refuseAll
	t0 := e.clock
	for e.clock.Sub(t0) < 10*time.Minute {
		if st := e.step(); st.RestartWanted || st.Ready {
			t.Fatalf("after %s: status %+v", e.clock.Sub(t0), st)
		}
		e.clock = e.clock.Add(DefaultPoll)
	}
	if e.admin.stops < 5 || e.s.nextTry.Sub(e.clock) <= DefaultRestartAfter-DefaultPoll {
		t.Fatalf("stops %d, next try in %s", e.admin.stops, e.s.nextTry.Sub(e.clock))
	}
}

// TestInputWatchEndsReadyAtOnce: the input watch runs apart from the loop.
// A change of the inputs ends Ready at once and starts the change clock
// when Caddy can run a full config. The minimal config needs no restart.
func TestInputWatchEndsReadyAtOnce(t *testing.T) {
	e, c := setup(t)
	e.served["shop.example.com"] = c.sum
	if st := e.step(); !st.Ready {
		t.Fatalf("status %+v", st)
	}
	e.routes(2, route("shop.example.com", "/"))
	e.s.checkInputs(e.clock)
	if st := e.s.Status(); e.s.Ready(e.clock) || st.Ready || st.Reason != reasonInputsChanged {
		t.Fatalf("status %+v", st)
	}
	var file Status
	raw, err := os.ReadFile(filepath.Join(e.dir, "status", "status.json"))
	if err != nil || json.Unmarshal(raw, &file) != nil || file.Ready {
		t.Fatalf("status file %s %v", raw, err)
	}
	// The change clock runs from the check, also when no step runs.
	if e.s.RestartWanted(e.clock.Add(DefaultRestartAfter-time.Nanosecond)) || !e.s.RestartWanted(e.clock.Add(DefaultRestartAfter)) {
		t.Fatal("the change clock does not run from the check")
	}
	e.clock = e.clock.Add(DefaultPoll)
	if st := e.step(); !st.Ready || st.AppliedGeneration != 2 || e.s.RestartWanted(e.clock.Add(time.Hour)) {
		t.Fatalf("status %+v", st)
	}

	// A change while a step loads: the step does not stop the clock, and
	// its status is not Ready. The next step builds the newest inputs.
	e.admin.loadHook = func() {
		e.admin.loadHook = nil
		e.routes(4, route("shop.example.com", "/"), route("new.example.com", "/"))
		e.s.checkInputs(e.clock)
	}
	e.routes(3, route("shop.example.com", "/"))
	e.clock = e.clock.Add(DefaultPoll)
	if st := e.step(); st.Ready || e.s.Ready(e.clock) || st.AppliedGeneration != 3 || !e.s.RestartWanted(e.clock.Add(DefaultRestartAfter)) {
		t.Fatalf("status %+v", st)
	}
	e.clock = e.clock.Add(DefaultPoll)
	if st := e.step(); !st.Ready || st.AppliedGeneration != 4 || e.s.RestartWanted(e.clock.Add(time.Hour)) {
		t.Fatalf("status %+v", st)
	}

	// Caddy runs the minimal config: an input change is no reason to
	// restart.
	e2, _ := setup(t)
	e2.remove(filepath.Join("config", RoutesKey))
	if st := e2.step(); st.Config != ConfigMinimal || st.RestartWanted {
		t.Fatalf("status %+v", st)
	}
	e2.routes(3, route("shop.example.com", "/"))
	e2.s.checkInputs(e2.clock)
	if e2.s.RestartWanted(e2.clock.Add(time.Hour)) {
		t.Fatal("the change clock runs for the minimal config")
	}
}

// TestUnansweredLoadCountsAsRunning: a load whose answer is lost, and then
// the inputs change while the admin socket does not answer. Caddy can run
// the config of that load, which the new inputs do not allow, so the
// change clock runs, and the sidecar sends no other load.
func TestUnansweredLoadCountsAsRunning(t *testing.T) {
	e, _ := setup(t)
	e.remove(filepath.Join("config", RoutesKey))
	if st := e.step(); st.Config != ConfigMinimal {
		t.Fatalf("status %+v", st)
	}
	e.routes(2, route("shop.example.com", "/"))
	e.admin.lostAnswer = true
	e.admin.loadHook = func() { e.admin.hasIDErr = errors.New("context deadline exceeded") }
	if st := e.step(); st.RestartWanted || e.admin.attempts != 2 {
		t.Fatalf("loads %d status %+v", e.admin.attempts, st)
	}
	e.admin.loadHook = nil
	e.routes(3, route("shop.example.com", "/"), route("new.example.com", "/"))
	t0 := e.clock
	for e.clock.Sub(t0) < DefaultRestartAfter {
		if st := e.step(); st.RestartWanted {
			t.Fatalf("after %s: status %+v", e.clock.Sub(t0), st)
		}
		e.clock = e.clock.Add(DefaultPoll)
	}
	if st := e.step(); !st.RestartWanted || e.admin.attempts != 2 {
		t.Fatalf("loads %d status %+v", e.admin.attempts, st)
	}
}

// TestNewProcessIsNotStopped: a stop that got no answer, and then a new
// Caddy process whose admin socket does not answer at first. The new
// socket shows that the old process is gone, so the sidecar does not stop
// the new one. The restart is the one that the stop asked for, so the
// backoff of the stop applies before the next load.
func TestNewProcessIsNotStopped(t *testing.T) {
	e, c := setup(t)
	e.served["shop.example.com"] = c.sum
	e.step()
	e.write(filepath.Join("config", RoutesKey), []byte(`{`))
	e.admin.refuse = refuseAll
	e.admin.stopErr = errors.New("EOF")
	if st := e.step(); !strings.Contains(st.Reason, "not confirmed") {
		t.Fatalf("status %+v", st)
	}
	stops, attempts := e.admin.stops, e.admin.attempts
	e.admin.restart()
	e.admin.stopErr, e.admin.refuse = nil, nil
	e.admin.hasIDErr = errors.New("context deadline exceeded")
	e.clock = e.clock.Add(DefaultPoll)
	if st := e.step(); e.admin.stops != stops || e.admin.attempts != attempts || st.RestartWanted || strings.Contains(st.Reason, "not confirmed") {
		t.Fatalf("stops %d loads %d status %+v", e.admin.stops-stops, e.admin.attempts-attempts, st)
	}
	e.admin.hasIDErr = nil
	if !e.s.nextTry.After(e.clock) {
		t.Fatal("no backoff after the restart that the stop asked for")
	}
	e.clock = e.s.nextTry
	if st := e.step(); st.Config != ConfigMinimal || st.RestartWanted || e.admin.stops != stops {
		t.Fatalf("stops %d status %+v", e.admin.stops-stops, st)
	}
}

// TestTLSChecksRunTogether: the TLS checks of all hosts run at the same
// time within one limit, and the first failed check ends Ready while the
// other checks still run.
func TestTLSChecksRunTogether(t *testing.T) {
	e := newEnv(t)
	hosts := []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com", "e.example.com"}
	var rs []routes.Route
	sums := map[string][32]byte{}
	for i, h := range hosts {
		rs = append(rs, route(h, "/"))
		c := makeCert(t, h, int64(100+i), e.clock.Add(time.Hour))
		e.write("certs/"+h+".pem", c.pem)
		sums[h] = c.sum
	}
	e.routes(1, rs...)
	e.write("certs/thumbprint", []byte(testThumbprint))
	var failA atomic.Bool
	var running, finished atomic.Int32
	var release chan struct{}
	e.s.served = func(ctx context.Context, _, host string) ([32]byte, error) {
		running.Add(1)
		defer running.Add(-1)
		if !failA.Load() {
			return sums[host], nil
		}
		if host == "a.example.com" {
			return [32]byte{}, errors.New("another leaf")
		}
		defer finished.Add(1)
		select {
		case <-release:
			return sums[host], nil
		case <-ctx.Done():
			return [32]byte{}, ctx.Err()
		}
	}
	if st := e.step(); !st.Ready {
		t.Fatalf("status %+v", st)
	}
	// A step one poll before the next round of checks keeps the status
	// fresh, so below only the failed check can end Ready.
	e.clock = e.clock.Add(e.s.cfg.TLSCheckEvery - e.s.cfg.Poll)
	if st := e.step(); !st.Ready {
		t.Fatalf("status %+v", st)
	}
	failA.Store(true)
	release = make(chan struct{})
	// A long limit: in this part only the release ends the other checks.
	e.s.tlsTimeout = time.Minute
	e.clock = e.clock.Add(e.s.cfg.Poll)
	if !e.s.Ready(e.clock) {
		t.Fatal("the status is not fresh before the round of checks")
	}
	done := make(chan Status, 1)
	go func() { done <- e.step() }()
	deadline := time.Now().Add(10 * time.Second)
	for e.s.Ready(e.clock) {
		if time.Now().After(deadline) {
			t.Fatal("still ready after a failed check")
		}
		time.Sleep(time.Millisecond)
	}
	// Ready ended while the other checks wait.
	if n := finished.Load(); n != 0 {
		t.Fatalf("Ready ended after %d other checks", n)
	}
	// The other four checks run at the same time.
	for running.Load() < int32(len(hosts)-1) {
		if time.Now().After(deadline) {
			t.Fatalf("%d checks run at the same time", running.Load())
		}
		time.Sleep(time.Millisecond)
	}
	close(release)
	st := <-done
	if st.Ready || hostState(st, "a.example.com").TLS != TLSLoading || hostState(st, "e.example.com").TLS != TLSServing {
		t.Fatalf("status %+v", st)
	}
	// Checks that get no answer end at the one limit.
	e.s.tlsTimeout = 300 * time.Millisecond
	release = make(chan struct{})
	e.clock = e.clock.Add(DefaultTLSCheckEvery)
	start := time.Now()
	st = e.step()
	if d := time.Since(start); st.Ready || d < e.s.tlsTimeout || d > 5*time.Second || hostState(st, "b.example.com").TLS != TLSLoading {
		t.Fatalf("after %s: status %+v", d, st)
	}
}

// TestLoadInFlightStartsTheClock: Caddy runs the minimal config, and a load
// of a full config is on its way. Caddy can take it at any time, so an
// input change during the load starts the change clock at once, before
// the answer.
func TestLoadInFlightStartsTheClock(t *testing.T) {
	e, c := setup(t)
	e.served["shop.example.com"] = c.sum
	e.remove(filepath.Join("config", RoutesKey))
	if st := e.step(); st.Config != ConfigMinimal || st.RestartWanted {
		t.Fatalf("status %+v", st)
	}
	e.routes(2, route("shop.example.com", "/"))
	during := false
	e.admin.loadHook = func() {
		e.admin.loadHook = nil
		e.routes(3, route("new.example.com", "/"))
		e.s.checkInputs(e.clock)
		during = e.s.RestartWanted(e.clock.Add(DefaultRestartAfter))
	}
	e.clock = e.clock.Add(DefaultPoll)
	t0 := e.clock
	st := e.step()
	if !during || st.Ready || st.AppliedGeneration != 2 || !e.s.RestartWanted(t0.Add(DefaultRestartAfter)) {
		t.Fatalf("clock during the load %t, status %+v", during, st)
	}
	e.clock = e.clock.Add(DefaultPoll)
	if st := e.step(); st.AppliedGeneration != 3 || e.s.RestartWanted(e.clock.Add(time.Hour)) {
		t.Fatalf("status %+v", st)
	}
}

// TestStalePlanStartsTheClockAtTheChange: the inputs change after the plan
// of a step and before its load, while Caddy runs the minimal config, so
// the watch starts no clock. When the load of the older plan goes through,
// the step starts the clock at the time that the sidecar saw the change.
func TestStalePlanStartsTheClockAtTheChange(t *testing.T) {
	e, c := setup(t)
	e.served["shop.example.com"] = c.sum
	e.remove(filepath.Join("config", RoutesKey))
	if st := e.step(); st.Config != ConfigMinimal {
		t.Fatalf("status %+v", st)
	}
	e.routes(2, route("shop.example.com", "/"))
	e.clock = e.clock.Add(DefaultPoll)
	seen := e.clock.Add(time.Second)
	instance := e.s.instance
	e.s.instance = func() (string, error) {
		e.s.instance = instance
		e.routes(3, route("new.example.com", "/"))
		e.s.checkInputs(seen)
		return instance()
	}
	st := e.step()
	if st.Ready || st.AppliedGeneration != 2 || e.s.RestartWanted(seen.Add(DefaultRestartAfter-time.Nanosecond)) || !e.s.RestartWanted(seen.Add(DefaultRestartAfter)) {
		t.Fatalf("status %+v", st)
	}
}

// TestCertificateValidityLimits: a limit of the validity period of a
// certificate of the plan makes the plan stale at that time, without a
// new input: Ready ends, the change clock runs from the limit, and the
// next step builds the config again. A check after the end is not Serving.
func TestCertificateValidityLimits(t *testing.T) {
	one := func(t *testing.T, serial int64, notBefore, notAfter time.Time) (*env, testCert) {
		e := newEnv(t)
		e.routes(1, route("shop.example.com", "/"))
		e.write("certs/thumbprint", []byte(testThumbprint))
		c := makeCertWindow(t, "shop.example.com", serial, notBefore, notAfter)
		e.write("certs/shop.example.com.pem", c.pem)
		return e, c
	}
	t.Run("the end", func(t *testing.T) {
		e, c := one(t, 7, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 11, 26, 12, 0, 5, 0, time.UTC))
		end := e.clock.Add(5 * time.Second)
		e.served["shop.example.com"] = c.sum
		st := e.step()
		if !st.Ready || !st.ReadyUntil.Equal(end) || !e.s.Ready(end.Add(-time.Nanosecond)) || e.s.Ready(end) {
			t.Fatalf("status %+v", st)
		}
		e.s.checkInputs(end.Add(time.Second))
		if st := e.s.Status(); st.Ready || e.s.RestartWanted(end.Add(DefaultRestartAfter-time.Nanosecond)) || !e.s.RestartWanted(end.Add(DefaultRestartAfter)) {
			t.Fatalf("status %+v", st)
		}
		e.clock = end.Add(time.Second)
		st = e.step()
		if h := hostState(st, "shop.example.com"); h.TLS != TLSInvalid || st.Config != ConfigFull || e.s.RestartWanted(e.clock.Add(time.Hour)) {
			t.Fatalf("status %+v", st)
		}
	})
	t.Run("a check after the end", func(t *testing.T) {
		e, c := one(t, 8, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 11, 26, 12, 1, 0, 0, time.UTC))
		end := e.clock.Add(time.Minute)
		e.s.served = func(context.Context, string, string) ([32]byte, error) {
			e.clock = end
			return c.sum, nil
		}
		if st := e.step(); st.Ready || hostState(st, "shop.example.com").TLS == TLSServing {
			t.Fatalf("status %+v", st)
		}
		// The check does not count, so a later step checks again.
		if _, seen := e.s.serving["shop.example.com"]; seen {
			t.Fatal("a check after the end counts")
		}
	})
	t.Run("the start", func(t *testing.T) {
		e, c := one(t, 9, time.Date(2026, 11, 26, 12, 0, 5, 0, time.UTC), time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC))
		start := e.clock.Add(5 * time.Second)
		e.served["shop.example.com"] = c.sum
		st := e.step()
		if !st.Ready || hostState(st, "shop.example.com").TLS != TLSInvalid || !e.s.Ready(start.Add(-time.Nanosecond)) || e.s.Ready(start) {
			t.Fatalf("status %+v", st)
		}
		e.clock = start
		if st := e.step(); !st.Ready || hostState(st, "shop.example.com").TLS != TLSServing {
			t.Fatalf("status %+v", st)
		}
	})
}

// TestNewProcessRetiresTheOldClock: the change clock of an old process ran
// past its deadline, and the kubelet restarted Caddy. The new process
// answers no ID check and no load at first. No request of the sidecar
// reached it, so it runs its startup config: the old clock ends, and its
// own startup window starts.
func TestNewProcessRetiresTheOldClock(t *testing.T) {
	errTimeout := errors.New("context deadline exceeded")
	e, c := setup(t)
	e.served["shop.example.com"] = c.sum
	e.step()
	e.admin.loadErr, e.admin.hasIDErr = errTimeout, errTimeout
	e.routes(2, route("shop.example.com", "/"))
	e.s.checkInputs(e.clock)
	e.clock = e.clock.Add(DefaultRestartAfter + DefaultPoll)
	if st := e.step(); !st.RestartWanted {
		t.Fatalf("status %+v", st)
	}
	e.admin.restart()
	e.clock = e.clock.Add(DefaultPoll)
	t0 := e.clock
	if st := e.step(); st.RestartWanted || e.livez() != http.StatusOK {
		t.Fatalf("status %+v", st)
	}
	e.admin.hasIDErr = nil
	for e.clock.Sub(t0) < DefaultRestartAfter-DefaultPoll {
		e.clock = e.clock.Add(DefaultPoll)
		if st := e.step(); st.RestartWanted {
			t.Fatalf("after %s: status %+v", e.clock.Sub(t0), st)
		}
	}
	e.clock = t0.Add(DefaultRestartAfter)
	if st := e.step(); !st.RestartWanted {
		t.Fatal("the window of the new process does not end")
	}
}

// TestNoRequestToAnUnseenProcess: a stop got no answer, and a new Caddy
// process binds the admin socket after a step read the key. The requests
// of that step name the old key, so none of them reaches the new process:
// the sidecar does not stop it. The next step sees the new key.
func TestNoRequestToAnUnseenProcess(t *testing.T) {
	e, c := setup(t)
	e.served["shop.example.com"] = c.sum
	e.step()
	e.write(filepath.Join("config", RoutesKey), []byte(`{`))
	e.admin.refuse = refuseAll
	e.admin.stopErr = errors.New("EOF")
	if st := e.step(); !strings.Contains(st.Reason, "not confirmed") {
		t.Fatalf("status %+v", st)
	}
	stops, sent := e.admin.stops, e.admin.notSent
	e.admin.stopErr = nil
	e.admin.hasIDErr = errors.New("context deadline exceeded")
	instance := e.s.instance
	e.s.instance = func() (string, error) {
		e.s.instance = instance
		key, err := instance()
		e.admin.restart()
		return key, err
	}
	e.clock = e.clock.Add(DefaultPoll)
	if st := e.step(); e.admin.stops != stops || e.admin.notSent == sent || !strings.Contains(st.Reason, "not confirmed") {
		t.Fatalf("stops %d not sent %d status %+v", e.admin.stops-stops, e.admin.notSent-sent, st)
	}
	e.admin.hasIDErr, e.admin.refuse = nil, nil
	e.clock = e.clock.Add(DefaultPoll)
	if st := e.step(); e.admin.stops != stops || st.RestartWanted || strings.Contains(st.Reason, "not confirmed") {
		t.Fatalf("stops %d status %+v", e.admin.stops-stops, st)
	}
}

// TestAdminSendsOnlyToTheSeenProcess: a request goes out only with a
// process key, and only when the incarnation file has that key before and
// after the connect.
func TestAdminSendsOnlyToTheSeenProcess(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "a.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var n atomic.Int32
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n.Add(1)
		_, _ = w.Write([]byte(`{}`))
	}), ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()
	inc := filepath.Join(dir, "incarnation")
	writeKey(t, inc, procA)
	a := NewAdmin(sock, inc)
	key := a.key()
	if key != procA {
		t.Fatalf("key %q", key)
	}
	if ok, err := a.HasID(withProcessKey(context.Background(), key), "x"); !ok || err != nil || n.Load() != 1 {
		t.Fatalf("the seen process: %t %v %d", ok, err, n.Load())
	}
	// No process key: no request.
	for _, ctx := range []context.Context{context.Background(), withProcessKey(context.Background(), "")} {
		if _, err := a.HasID(ctx, "x"); !isNotSent(err) {
			t.Fatalf("no key: %v", err)
		}
		if err := a.Load(ctx, []byte(`{}`)); !isNotSent(err) || isRefusal(err) {
			t.Fatalf("no key: %v", err)
		}
	}
	other := withProcessKey(context.Background(), procB)
	if _, err := a.HasID(other, "x"); !isNotSent(err) {
		t.Fatalf("id check: %v", err)
	}
	if err := a.Stop(other); !isNotSent(err) {
		t.Fatalf("stop: %v", err)
	}
	if err := a.Load(other, []byte(`{}`)); !isNotSent(err) || isRefusal(err) {
		t.Fatalf("load: %v", err)
	}
	// The key changes during the connect: the connection closes unused.
	calls := 0
	a.readKey = func() (string, error) {
		calls++
		if calls == 1 {
			return key, nil
		}
		return procB, nil
	}
	if err := a.Stop(withProcessKey(context.Background(), key)); !isNotSent(err) || calls != 2 {
		t.Fatalf("stop: %v after %d key reads", err, calls)
	}
	// A new container wrote a new key: a request for the old key is not
	// sent.
	b := NewAdmin(sock, inc)
	writeKey(t, inc, procB)
	if _, err := b.HasID(withProcessKey(context.Background(), key), "x"); !isNotSent(err) {
		t.Fatalf("the old key: %v", err)
	}
	if n.Load() != 1 {
		t.Fatalf("%d requests reached the server", n.Load())
	}
	if _, err := NewAdmin(filepath.Join(dir, "none.sock"), inc).HasID(other, "x"); !isNotSent(err) {
		t.Fatalf("a missing socket: %v", err)
	}
	// No incarnation file (no Caddy container started): the empty key of
	// the file does not match a request without a key.
	if _, err := NewAdmin(sock, filepath.Join(dir, "none")).HasID(context.Background(), "x"); !isNotSent(err) || n.Load() != 1 {
		t.Fatalf("no incarnation file: %v, %d requests", err, n.Load())
	}
}

// The keys of two Caddy processes, as the start command writes them
// (version 4 UUIDs).
const (
	procA = "0b6f4c2e-3d1a-4f5e-9a7b-8c9d0e1f2a3b"
	procB = "1c7e5d3f-4e2b-4a6f-8b8c-9dae0f1a2b3c"
)

// writeKey writes key to the incarnation file at path with one rename, as
// the start command of the Caddy container does.
func writeKey(t *testing.T, path, key string) {
	t.Helper()
	if err := os.WriteFile(path+".new", []byte(key+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		t.Fatal(err)
	}
}

// TestIncarnationKey: the key reader takes only a regular file with one
// version 4 UUID. It does not follow a symbolic link, and it does not wait
// for a FIFO.
func TestIncarnationKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "incarnation")
	read := readIncarnation(path)
	// failed: the read gives no key, and it does not say "no file".
	failed := func(what, k string, err error) {
		t.Helper()
		if k != "" || err == nil || errors.Is(err, errNoKeyFile) {
			t.Errorf("%s: key %q, error %v", what, k, err)
		}
	}
	if k, err := read(); k != "" || !errors.Is(err, errNoKeyFile) {
		t.Fatalf("no file: key %q, error %v", k, err)
	}
	for body, want := range map[string]string{
		procA + "\n":                          procA,
		procA:                                 procA,
		"":                                    "",
		procA + "\n\n":                        "",
		" " + procA:                           "",
		strings.ToUpper(procA):                "",
		strings.Replace(procA, "-4", "-1", 1): "",
		procA + "\n" + strings.Repeat("0", maxKeyFile): "",
	} {
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		k, err := read()
		if want == "" {
			failed(strconv.Quote(body), k, err)
		} else if k != want || err != nil {
			t.Errorf("%q: key %q, error %v, want %q", body, k, err, want)
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "target")
	writeKey(t, target, procA)
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	k, err := read()
	failed("a symbolic link", k, err)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(path, 0o644); err != nil {
		t.Fatal(err)
	}
	readSoon := func(what string) {
		t.Helper()
		type result struct {
			k   string
			err error
		}
		got := make(chan result, 1)
		go func() {
			k, err := read()
			got <- result{k, err}
		}()
		select {
		case r := <-got:
			failed(what, r.k, r.err)
		case <-time.After(5 * time.Second):
			t.Fatalf("the key read waits for %s", what)
		}
	}
	readSoon("a FIFO without a writer")
	// A writer that stays open: a read would wait for more data.
	w, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.Close() })
	if _, err := w.WriteString(procA + "\n"); err != nil {
		t.Fatal(err)
	}
	readSoon("a FIFO with a key")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatal(err)
	}
	k, err = read()
	failed("a folder", k, err)
}

// TestLoadNotSentIsNotPending: a load whose dial fails did not reach
// Caddy, so it is no config that Caddy can run, and the next poll tries it
// again.
func TestLoadNotSentIsNotPending(t *testing.T) {
	e, c := setup(t)
	e.served["shop.example.com"] = c.sum
	e.admin.connRefused = true
	if st := e.step(); st.Ready || e.s.pending != nil || len(e.admin.loads) != 0 || e.admin.notSent == 0 {
		t.Fatalf("not sent %d status %+v", e.admin.notSent, st)
	}
	e.admin.connRefused = false
	e.clock = e.clock.Add(DefaultPoll)
	if st := e.step(); !st.Ready {
		t.Fatalf("status %+v", st)
	}
}

// TestLateLoadStaysUnsure: a load gets no answer, and Caddy does not run
// it when the sidecar asks. Caddy can still take it later, so it counts as
// a config that Caddy can run: when the inputs go back to the running
// config, the change clock runs and Ready stays off. A late take is found
// and replaced, and a new process ends it.
func TestLateLoadStaysUnsure(t *testing.T) {
	start := func(t *testing.T) *env {
		e, c := setup(t)
		e.served["shop.example.com"] = c.sum
		if st := e.step(); !st.Ready {
			t.Fatalf("status %+v", st)
		}
		e.admin.queue = true
		e.routes(2, route("shop.example.com", "/"))
		e.clock = e.clock.Add(DefaultPoll)
		if st := e.step(); st.Ready || e.s.pending == nil {
			t.Fatalf("status %+v", st)
		}
		e.admin.queue = false
		e.routes(1, route("shop.example.com", "/"), route("new.example.com", "/"))
		e.clock = e.clock.Add(DefaultPoll)
		t0 := e.clock
		if st := e.step(); st.Ready || len(e.s.unsure) != 1 || !e.s.RestartWanted(t0.Add(DefaultRestartAfter)) {
			t.Fatalf("unsure %d status %+v", len(e.s.unsure), st)
		}
		return e
	}
	t.Run("caddy takes it late", func(t *testing.T) {
		e := start(t)
		e.admin.commitQueued()
		e.clock = e.clock.Add(DefaultPoll)
		e.step()
		e.clock = e.clock.Add(DefaultPoll)
		if st := e.step(); !st.Ready || st.AppliedGeneration != 1 || len(e.s.unsure) != 0 || e.s.RestartWanted(e.clock.Add(time.Hour)) {
			t.Fatalf("unsure %d status %+v", len(e.s.unsure), st)
		}
	})
	t.Run("a new process", func(t *testing.T) {
		e := start(t)
		e.admin.restart()
		e.clock = e.clock.Add(DefaultPoll)
		e.step()
		e.clock = e.clock.Add(DefaultPoll)
		if st := e.step(); !st.Ready || len(e.s.unsure) != 0 || e.s.RestartWanted(e.clock.Add(time.Hour)) {
			t.Fatalf("unsure %d status %+v", len(e.s.unsure), st)
		}
	})
}

// TestTooManyUnsureLoadsAreUnknown: past maxUnsure loads, the sidecar does
// not know what Caddy can run.
func TestTooManyUnsureLoadsAreUnknown(t *testing.T) {
	e, c := setup(t)
	e.served["shop.example.com"] = c.sum
	e.step()
	p := &plan{kind: ConfigFull, marker: e.s.appliedMarker}
	for i := range maxUnsure + 1 {
		e.s.unsure = append(e.s.unsure, &pendingLoad{marker: "m" + strconv.Itoa(i), kind: ConfigMinimal})
	}
	if safe, mayServe := e.s.safeFor(p); safe || !mayServe {
		t.Fatalf("safe %t, may serve %t", safe, mayServe)
	}
	e.s.unsure = e.s.unsure[:maxUnsure]
	if safe, _ := e.s.safeFor(p); !safe {
		t.Fatal("minimal configs within the limit are not safe")
	}
}

// TestLivezSeesANewProcessAtOnce: the change clock of the old process ran
// out, and a new process started. /caddy-livez answers
// ok for it before a step saw it, and fails again only after the window of
// the new process.
func TestLivezSeesANewProcessAtOnce(t *testing.T) {
	e, c := setup(t)
	e.served["shop.example.com"] = c.sum
	e.step()
	e.admin.down = true
	e.routes(2, route("shop.example.com", "/"))
	e.s.checkInputs(e.clock)
	e.clock = e.clock.Add(DefaultRestartAfter)
	if e.livez() != http.StatusServiceUnavailable {
		t.Fatal("no restart for the old process")
	}
	e.admin.restart()
	if e.livez() != http.StatusOK {
		t.Fatal("the new process gets the clock of the old one")
	}
	e.clock = e.clock.Add(DefaultPoll)
	t0 := e.clock
	if st := e.step(); st.RestartWanted || e.livez() != http.StatusOK {
		t.Fatalf("status %+v", st)
	}
	e.clock = t0.Add(DefaultRestartAfter)
	if e.livez() != http.StatusServiceUnavailable {
		t.Fatal("the window of the new process does not end")
	}
}

// TestNewProcessDropsTheOldClockAtOnce: the change clock of the old process
// ran out, and the inputs change again in the step that sees the new
// process. The clock of the new process starts at that change, so the old
// deadline does not end the new process.
func TestNewProcessDropsTheOldClockAtOnce(t *testing.T) {
	errTimeout := errors.New("context deadline exceeded")
	e, c := setup(t)
	e.served["shop.example.com"] = c.sum
	e.step()
	e.admin.loadErr, e.admin.hasIDErr = errTimeout, errTimeout
	e.routes(2, route("shop.example.com", "/"))
	e.s.checkInputs(e.clock)
	e.clock = e.clock.Add(DefaultRestartAfter + DefaultPoll)
	if st := e.step(); !st.RestartWanted {
		t.Fatalf("status %+v", st)
	}
	e.admin.restart()
	e.clock = e.clock.Add(DefaultPoll)
	t0 := e.clock
	instance := e.s.instance
	e.s.instance = func() (string, error) {
		e.s.instance = instance
		e.routes(3, route("new.example.com", "/"))
		e.s.checkInputs(t0)
		return instance()
	}
	if st := e.step(); st.RestartWanted || e.livez() != http.StatusOK {
		t.Fatalf("status %+v", st)
	}
	if e.s.RestartWanted(t0.Add(DefaultRestartAfter-time.Nanosecond)) || !e.s.RestartWanted(t0.Add(DefaultRestartAfter)) {
		t.Fatal("the clock of the new process does not start at the change")
	}
}

// TestTwoLateLoadsOfOneConfig: two loads of one config get no answer, and
// Caddy runs neither when the sidecar asks. Caddy takes the first one late:
// the second one can still come, so the config stays unsure until Caddy
// took both.
func TestTwoLateLoadsOfOneConfig(t *testing.T) {
	e, c := setup(t)
	e.served["shop.example.com"] = c.sum
	e.step()
	e.admin.queue = true
	e.routes(2, route("shop.example.com", "/"))
	e.step()
	e.clock = e.clock.Add(DefaultPoll)
	e.step()
	if len(e.admin.queued) != 2 || e.s.pending == nil {
		t.Fatalf("%d queued loads", len(e.admin.queued))
	}
	e.admin.queue = false
	e.routes(1, route("shop.example.com", "/"), route("new.example.com", "/"))
	e.clock = e.clock.Add(DefaultPoll)
	if st := e.step(); st.Ready || len(e.s.unsure) != 1 || e.s.unsure[0].waiting != 2 {
		t.Fatalf("unsure %v status %+v", e.s.unsure, st)
	}
	for _, left := range []int{1, 0} {
		e.admin.commitQueued()
		e.clock = e.clock.Add(DefaultPoll)
		e.step()
		e.clock = e.clock.Add(DefaultPoll)
		st := e.step()
		if len(e.s.unsure) != left || st.Ready != (left == 0) || st.AppliedGeneration != 1 {
			t.Fatalf("%d left: unsure %d status %+v", left, len(e.s.unsure), st)
		}
	}
}

// TestForcedLoadWithoutAnswerStaysUnsure: a forced load of the running
// config gets no answer. Caddy can still take it after a newer config, and
// that brings back the old config. So after an input change the clock runs
// until Caddy took it, and the sidecar finds the late take.
func TestForcedLoadWithoutAnswerStaysUnsure(t *testing.T) {
	e, c := setup(t)
	e.served["shop.example.com"] = makeCert(t, "shop.example.com", 79, e.clock.Add(time.Hour)).sum
	e.step()
	e.admin.queue = true
	t0 := e.clock
	for e.admin.attempts == 1 {
		if e.clock.Sub(t0) > 2*reloadAfter {
			t.Fatal("no forced load")
		}
		e.clock = e.clock.Add(DefaultPoll)
		e.step()
	}
	e.admin.queue = false
	e.clock = e.clock.Add(DefaultPoll)
	e.step()
	if len(e.s.unsure) != 1 || len(e.admin.queued) != 1 {
		t.Fatalf("unsure %d queued %d", len(e.s.unsure), len(e.admin.queued))
	}
	e.served["shop.example.com"] = c.sum
	e.routes(2, route("shop.example.com", "/"))
	e.clock = e.clock.Add(DefaultPoll)
	t1 := e.clock
	if st := e.step(); st.Ready || st.AppliedGeneration != 2 || !e.s.RestartWanted(t1.Add(DefaultRestartAfter)) {
		t.Fatalf("status %+v", st)
	}
	e.admin.commitQueued()
	e.clock = e.clock.Add(DefaultPoll)
	e.step()
	e.clock = e.clock.Add(DefaultPoll)
	if st := e.step(); !st.Ready || st.AppliedGeneration != 2 || len(e.s.unsure) != 0 || e.s.RestartWanted(e.clock.Add(time.Hour)) {
		t.Fatalf("unsure %d status %+v", len(e.s.unsure), st)
	}
}

// TestConfirmedStopKeepsItsBackoff: a stop that Caddy answered, while a
// load is unsure. The new process gets no load before the backoff of the
// stop ends.
func TestConfirmedStopKeepsItsBackoff(t *testing.T) {
	e, c := setup(t)
	e.served["shop.example.com"] = c.sum
	e.step()
	e.admin.queue = true
	e.routes(2, route("shop.example.com", "/"))
	e.step()
	e.admin.queue = false
	e.write(filepath.Join("config", RoutesKey), []byte(`{`))
	e.admin.refuse = refuseAll
	e.clock = e.clock.Add(DefaultPoll)
	stops := e.admin.stops
	e.step()
	if e.admin.stops != stops+1 || !e.s.nextTry.After(e.clock) {
		t.Fatalf("stops %d next try %s", e.admin.stops-stops, e.s.nextTry.Sub(e.clock))
	}
	next, attempts := e.s.nextTry, e.admin.attempts
	e.clock = e.clock.Add(next.Sub(e.clock) / 2)
	e.step()
	if e.admin.attempts != attempts || !e.s.nextTry.Equal(next) {
		t.Fatalf("loads %d before the backoff ends", e.admin.attempts-attempts)
	}
}

// TestUnsureEntriesHaveALimit: past maxUnsure+1 entries, unsure grows no
// more, and the sidecar asks Caddy about none of them.
func TestUnsureEntriesHaveALimit(t *testing.T) {
	e, _ := setup(t)
	e.step()
	for i := range maxUnsure + 5 {
		e.s.addUnsure(&pendingLoad{marker: "m" + strconv.Itoa(i), kind: ConfigFull})
	}
	if len(e.s.unsure) != maxUnsure+1 {
		t.Fatalf("%d entries", len(e.s.unsure))
	}
	e.admin.hasIDErr = errors.New("asked")
	if found, err := e.s.adoptUnsure(context.Background(), e.clock); found || err != nil {
		t.Fatalf("found %t err %v", found, err)
	}
}

// TestAdoptedLoadNeedsNoMoreAnswers: Caddy takes a load, and its answer is
// lost. The first ID check of the next step shows the config, and then the
// admin socket stops answering. The sidecar knows that Caddy runs the
// allowed config, so it sends no other load and does not restart Caddy.
func TestAdoptedLoadNeedsNoMoreAnswers(t *testing.T) {
	e, c := setup(t)
	e.served["shop.example.com"] = c.sum
	e.step()
	e.admin.lostAnswer = true
	e.routes(2, route("shop.example.com", "/"))
	e.step()
	e.admin.lostAnswer = false
	e.admin.loadErr = errors.New("context deadline exceeded")
	e.admin.idLimited, e.admin.idAnswers = true, 1
	attempts := e.admin.attempts
	t0 := e.clock
	for e.clock.Sub(t0) <= DefaultRestartAfter+DefaultPoll {
		e.clock = e.clock.Add(DefaultPoll)
		if st := e.step(); st.RestartWanted || st.AppliedGeneration != 2 || e.admin.attempts != attempts {
			t.Fatalf("after %s: loads %d status %+v", e.clock.Sub(t0), e.admin.attempts-attempts, st)
		}
	}
}

// TestReplacementBeforeItsSocket: the change clock of the old process ran
// out, and the kubelet starts a new Caddy container. Its process takes 12 s
// before it listens on the admin socket. Its key is new from the start of
// the container, so /caddy-livez answers ok at each probe (5 s and 10 s
// after the start), no request reaches a process before the socket, and
// the new process then takes the config.
func TestReplacementBeforeItsSocket(t *testing.T) {
	e, c := setup(t)
	e.served["shop.example.com"] = c.sum
	e.step()
	e.admin.down = true
	e.routes(2, route("shop.example.com", "/"))
	e.s.checkInputs(e.clock)
	for range DefaultRestartAfter/DefaultPoll + 1 {
		e.clock = e.clock.Add(DefaultPoll)
		e.step()
	}
	if e.livez() != http.StatusServiceUnavailable {
		t.Fatal("no restart for the old process")
	}
	e.admin.down = false
	e.admin.restartUnbound()
	attempts := e.admin.attempts
	start := e.clock
	for sec := range 12 {
		e.clock = start.Add(time.Duration(sec) * time.Second)
		if sec%2 == 1 {
			e.step()
		}
		if e.livez() != http.StatusOK {
			t.Fatalf("/caddy-livez fails %d s after the start", sec)
		}
	}
	if e.admin.attempts != attempts || e.admin.notSent == 0 {
		t.Fatalf("%d loads reached a process, %d not sent", e.admin.attempts-attempts, e.admin.notSent)
	}
	e.admin.connRefused = false
	e.clock = start.Add(12 * time.Second)
	if st := e.step(); !st.Ready || st.AppliedGeneration != 2 || e.livez() != http.StatusOK || e.s.RestartWanted(e.clock.Add(time.Hour)) {
		t.Fatalf("status %+v", st)
	}
}

// TestReplacementThatNeverListens: a new process that never listens on the
// admin socket gets one window from the first step that sees it. Then
// /caddy-livez fails, and the next container gets its own window.
func TestReplacementThatNeverListens(t *testing.T) {
	e, c := setup(t)
	e.served["shop.example.com"] = c.sum
	e.step()
	e.admin.restartUnbound()
	e.clock = e.clock.Add(DefaultPoll)
	t0 := e.clock
	for ; e.clock.Sub(t0) < DefaultRestartAfter; e.clock = e.clock.Add(DefaultPoll) {
		if st := e.step(); st.RestartWanted || e.livez() != http.StatusOK || e.admin.attempts != 1 {
			t.Fatalf("%s after the first step: loads %d status %+v", e.clock.Sub(t0), e.admin.attempts, st)
		}
	}
	if st := e.step(); !st.RestartWanted || e.livez() != http.StatusServiceUnavailable {
		t.Fatalf("no restart: status %+v", st)
	}
	e.admin.restartUnbound()
	if e.livez() != http.StatusOK {
		t.Fatal("the next container gets the window of the old one")
	}
	e.clock = e.clock.Add(DefaultPoll)
	if st := e.step(); st.RestartWanted || e.livez() != http.StatusOK {
		t.Fatalf("status %+v", st)
	}
}

// TestFirstProcessAfterTheSidecarStart: the sidecar starts before Caddy, as
// in the pod, and sends no request without a key. The change clock of the
// unknown state runs out while the image of Caddy downloads. The first key
// comes after a step saw none, so it is a new process: it gets its own
// window, also when it listens only 12 s after its start.
func TestFirstProcessAfterTheSidecarStart(t *testing.T) {
	e, c := setup(t)
	e.served["shop.example.com"] = c.sum
	e.admin.absent = true
	t0 := e.clock
	for ; e.clock.Sub(t0) <= DefaultRestartAfter; e.clock = e.clock.Add(DefaultPoll) {
		e.step()
	}
	if !e.s.RestartWanted(e.clock) || e.admin.attempts != 0 || e.admin.notSent == 0 {
		t.Fatalf("loads %d, not sent %d", e.admin.attempts, e.admin.notSent)
	}
	e.admin.absent, e.admin.connRefused = false, true
	if e.livez() != http.StatusOK {
		t.Fatal("the first process gets the clock of the unknown state")
	}
	start := e.clock
	for ; e.clock.Sub(start) < 12*time.Second; e.clock = e.clock.Add(DefaultPoll) {
		if st := e.step(); st.RestartWanted || e.livez() != http.StatusOK {
			t.Fatalf("%s after the start: status %+v", e.clock.Sub(start), st)
		}
	}
	e.admin.connRefused = false
	if st := e.step(); !st.Ready || e.admin.attempts != 1 {
		t.Fatalf("loads %d status %+v", e.admin.attempts, st)
	}
}

// TestSidecarRestartKeepsAnUnknownProcess: the sidecar restarts while Caddy
// runs, so a key is there at the first step. That process can run any
// config of the old sidecar: it is not new, and when it does not answer,
// the change clock of the unknown state runs out.
func TestSidecarRestartKeepsAnUnknownProcess(t *testing.T) {
	e, _ := setup(t)
	e.admin.down = true
	t0 := e.clock
	e.step()
	if e.s.onStartup || !e.s.changeSince.Equal(t0) {
		t.Fatalf("the process counts as new: on startup %t, clock %s", e.s.onStartup, e.s.changeSince)
	}
	e.clock = t0.Add(DefaultRestartAfter)
	if st := e.step(); !st.RestartWanted || e.livez() != http.StatusServiceUnavailable {
		t.Fatalf("status %+v", st)
	}
}

// expiringSetup is setup with one host whose certificate ends at end.
func expiringSetup(t *testing.T, end time.Time) (*env, testCert) {
	e := newEnv(t)
	e.routes(1, route("shop.example.com", "/"))
	e.write("certs/thumbprint", []byte(testThumbprint+"\n"))
	e.write("certs/generation", []byte("5"))
	c := makeCert(t, "shop.example.com", 1001, end)
	e.write("certs/shop.example.com.pem", c.pem)
	e.served["shop.example.com"] = c.sum
	return e, c
}

// TestSlowLoadKeepsTheExpiryClock: the certificate of the plan expires while
// its load is in flight, the input watch starts the clock at the expiry, and
// the load then gets its answer. The settle of that step judges the plan at
// its own time, so the clock stays, also in the next step, whose plan drops
// the expired certificate.
func TestSlowLoadKeepsTheExpiryClock(t *testing.T) {
	end := time.Date(2026, 11, 26, 12, 0, 1, 0, time.UTC)
	e, _ := expiringSetup(t, end)
	e.admin.loadHook = func() {
		e.admin.loadHook = nil
		e.clock = e.clock.Add(2 * time.Second)
		e.s.checkInputs(e.clock)
		e.clock = e.clock.Add(2900 * time.Millisecond)
	}
	e.step()
	if got := e.s.changeSince; !got.Equal(end) || e.admin.attempts != 1 {
		t.Fatalf("the clock starts at %s, the expiry is %s", got, end)
	}
	e.admin.down = true
	e.step()
	if !e.s.RestartWanted(end.Add(DefaultRestartAfter)) || e.s.RestartWanted(end.Add(DefaultRestartAfter-time.Nanosecond)) {
		t.Fatal("the clock does not start at the expiry")
	}
}

// TestReplacedPlanKeepsTheChangeTime: the certificate of the plan expires,
// and the next step starts before the input watch sees it. The clock starts
// at the expiry, not at the step whose plan replaces the old one.
func TestReplacedPlanKeepsTheChangeTime(t *testing.T) {
	end := time.Date(2026, 11, 26, 12, 0, 1, 0, time.UTC)
	e, _ := expiringSetup(t, end)
	if st := e.step(); !st.Ready {
		t.Fatalf("status %+v", st)
	}
	e.admin.down = true
	e.clock = end.Add(1500 * time.Millisecond)
	e.step()
	if !e.s.RestartWanted(end.Add(DefaultRestartAfter)) || e.s.RestartWanted(end.Add(DefaultRestartAfter-time.Nanosecond)) {
		t.Fatalf("the clock starts at %s, the expiry is %s", e.s.changeSince, end)
	}
}

// TestStatusJudgesValidityAtItsTime: the certificate of a host expires
// during a step, after the plan and its TLS check. The status of that step
// shows the host as Invalid, not as Serving, and it is not Ready. The
// reason names the certificate, because the status itself found the
// expiry.
func TestStatusJudgesValidityAtItsTime(t *testing.T) {
	end := time.Date(2026, 11, 26, 12, 0, 10, 0, time.UTC)
	e, _ := expiringSetup(t, end)
	if st := e.step(); !st.Ready {
		t.Fatalf("status %+v", st)
	}
	e.clock = end.Add(-time.Second)
	e.admin.idHook = func() {
		e.admin.idHook = nil
		e.clock = end.Add(time.Second)
	}
	st := e.step()
	h := hostState(st, "shop.example.com")
	if st.Ready || st.Reason != "the certificate of shop.example.com is outside its validity period" || h.TLS != TLSInvalid || e.admin.idHook != nil {
		t.Fatalf("host %+v status %+v", h, st)
	}
}

// TestPublishJudgesStalenessAtItsTime: the certificate of a second host
// becomes valid during a step. The plan of the step is stale when its
// status is published, so the status is not Ready.
func TestPublishJudgesStalenessAtItsTime(t *testing.T) {
	e, c := setup(t)
	e.served["shop.example.com"] = c.sum
	from := e.clock.Add(10 * time.Second)
	n := makeCertWindow(t, "new.example.com", 2002, from, from.Add(90*24*time.Hour))
	e.write("certs/new.example.com.pem", n.pem)
	if st := e.step(); !st.Ready || hostState(st, "new.example.com").TLS != TLSInvalid {
		t.Fatalf("status %+v", st)
	}
	e.clock = from.Add(-time.Second)
	e.admin.idHook = func() {
		e.admin.idHook = nil
		e.clock = from.Add(time.Second)
	}
	if st := e.step(); st.Ready || e.admin.idHook != nil || hostState(st, "shop.example.com").TLS != TLSServing {
		t.Fatalf("status %+v", st)
	}
}

// TestWatchEndsServingAtTheExpiry: the certificate of a host ends between
// two steps. The input watch withdraws a Ready status and marks the host
// Invalid at once. It marks the host also in a status that is not Ready (a
// fault of the admin socket kept the hosts of the last step). The status
// file has the same state.
func TestWatchEndsServingAtTheExpiry(t *testing.T) {
	for name, fault := range map[string]bool{"a Ready status": false, "a fault status": true} {
		t.Run(name, func(t *testing.T) {
			end := time.Date(2026, 11, 26, 12, 0, 10, 0, time.UTC)
			e, _ := expiringSetup(t, end)
			if st := e.step(); !st.Ready || hostState(st, "shop.example.com").TLS != TLSServing {
				t.Fatalf("status %+v", st)
			}
			if fault {
				e.admin.down = true
				e.clock = e.clock.Add(DefaultPoll)
				if st := e.step(); st.Ready || hostState(st, "shop.example.com").TLS != TLSServing {
					t.Fatalf("status %+v", st)
				}
			}
			e.s.checkInputs(end)
			st := e.s.Status()
			if h := hostState(st, "shop.example.com"); st.Ready || h.TLS != TLSInvalid || h.Message != hostOutsideValidity {
				t.Fatalf("host %+v status %+v", h, st)
			}
			var file Status
			raw, err := os.ReadFile(filepath.Join(e.dir, "status", "status.json"))
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(raw, &file); err != nil || file.Ready || hostState(file, "shop.example.com").TLS != TLSInvalid {
				t.Fatalf("status file %s %v", raw, err)
			}
		})
	}
}

// TestFaultStatusEndsServingAtTheExpiry: the certificate of a host ends
// during a step, and the ID check of that step fails. The fault status
// keeps the hosts of the last step, but the host is not Serving.
func TestFaultStatusEndsServingAtTheExpiry(t *testing.T) {
	end := time.Date(2026, 11, 26, 12, 0, 10, 0, time.UTC)
	e, _ := expiringSetup(t, end)
	if st := e.step(); !st.Ready {
		t.Fatalf("status %+v", st)
	}
	e.clock = end.Add(-time.Second)
	e.admin.idHook = func() {
		e.admin.idHook = nil
		e.clock = end.Add(time.Second)
		e.admin.down = true
	}
	st := e.step()
	h := hostState(st, "shop.example.com")
	if st.Ready || st.Reason != "the admin socket does not answer" || h.TLS != TLSInvalid || h.Message != hostOutsideValidity || e.admin.idHook != nil {
		t.Fatalf("host %+v status %+v", h, st)
	}
}

// TestExpireHosts: only a Serving host whose certificate ended changes. An
// end that cannot be read counts as passed.
func TestExpireHosts(t *testing.T) {
	end := time.Date(2026, 11, 26, 12, 0, 10, 0, time.UTC)
	hosts := []HostStatus{
		{Host: "a.example.com", TLS: TLSServing, NotAfter: end.Format(time.RFC3339)},
		{Host: "b.example.com", TLS: TLSServing, NotAfter: end.Add(time.Second).Format(time.RFC3339)},
		{Host: "c.example.com", TLS: TLSLoading, NotAfter: end.Format(time.RFC3339)},
		{Host: "d.example.com", TLS: TLSServing},
	}
	if !expireHosts(hosts, end) {
		t.Fatal("no host changed")
	}
	for i, want := range []TLSState{TLSInvalid, TLSServing, TLSLoading, TLSInvalid} {
		if hosts[i].TLS != want || (want == TLSInvalid) != (hosts[i].Message == hostOutsideValidity) {
			t.Errorf("host %+v, want %s", hosts[i], want)
		}
	}
	if expireHosts(hosts, end) {
		t.Fatal("a second call changed a host")
	}
}

// TestUnreadableKeyKeepsTheUnknownState: a read of the incarnation file
// fails (for example with too many open files). The read says nothing
// about the process, so it does not count as "no Caddy container started
// yet": when the sidecar restarts while Caddy runs, the key that a later
// read gives is not a new process, and the change clock of the unknown
// state runs on. After a key, a failed read does not count as a new process
// either.
func TestUnreadableKeyKeepsTheUnknownState(t *testing.T) {
	t.Run("before the first key", func(t *testing.T) {
		e, _ := setup(t)
		e.admin.down = true
		e.admin.keyErr = syscall.EMFILE
		t0 := e.clock
		e.step()
		e.admin.keyErr = nil
		e.clock = t0.Add(DefaultPoll)
		e.step()
		if e.s.onStartup || !e.s.changeSince.Equal(t0) {
			t.Fatalf("the process counts as new: on startup %t, clock %s", e.s.onStartup, e.s.changeSince)
		}
		e.clock = t0.Add(DefaultRestartAfter)
		if st := e.step(); !st.RestartWanted || e.livez() != http.StatusServiceUnavailable {
			t.Fatalf("status %+v", st)
		}
	})
	t.Run("after a key", func(t *testing.T) {
		e, c := setup(t)
		e.served["shop.example.com"] = c.sum
		if st := e.step(); !st.Ready || e.s.onStartup {
			t.Fatalf("status %+v", st)
		}
		e.admin.keyErr = syscall.EMFILE
		e.clock = e.clock.Add(DefaultPoll)
		e.step()
		if e.s.onStartup || e.s.instanceKey != "p0" {
			t.Fatalf("a failed read counts as a new process: on startup %t, key %q", e.s.onStartup, e.s.instanceKey)
		}
	})
}

// staleSetup is a sidecar on the minimal config (no route document) whose
// next step loads the full config of generation 2. t0 is the time of that
// step.
func staleSetup(t *testing.T) (e *env, t0 time.Time) {
	e, c := setup(t)
	e.served["shop.example.com"] = c.sum
	e.remove(filepath.Join("config", RoutesKey))
	if st := e.step(); st.Config != ConfigMinimal {
		t.Fatalf("status %+v", st)
	}
	e.changeRoutes(2, route("shop.example.com", "/"))
	e.clock = e.clock.Add(DefaultPoll)
	return e, e.clock
}

// changeRoutes writes the route document of gen as routes does, with a
// modification time of its own. The signature of the inputs reads the size
// and the modification time of each file, and two writes in one tick of the
// clock of the file system can get the same time. (A Secret volume changes
// the target of its data link at each update.)
func (e *env) changeRoutes(gen int64, rs ...routes.Route) {
	e.t.Helper()
	e.routes(gen, rs...)
	at := time.Unix(1_000_000_000+gen, 0)
	if err := os.Chtimes(filepath.Join(e.dir, "config", RoutesKey), at, at); err != nil {
		e.t.Fatal(err)
	}
}

// clockStartsAt checks that the change clock started at at.
func clockStartsAt(t *testing.T, e *env, at time.Time) {
	t.Helper()
	if e.s.RestartWanted(at.Add(DefaultRestartAfter-time.Nanosecond)) || !e.s.RestartWanted(at.Add(DefaultRestartAfter)) {
		t.Fatalf("the clock does not start at %s: %s", at, e.s.changeSince)
	}
}

// TestStalePlanKeepsTheFirstChange: the inputs of a plan change more than
// once after the plan and before its load goes through, while Caddy runs
// the minimal config, so the watch starts no clock. The step starts the
// clock at the first change, not at the latest one. A change back to the
// inputs of the plan ends the staleness, so a later change starts it again.
func TestStalePlanKeepsTheFirstChange(t *testing.T) {
	for _, tc := range []struct {
		name  string
		gens  []int64 // generations that the watch sees, a second apart; 0 is the plan again
		first int     // the index of the change at which the clock starts
	}{
		{"two changes", []int64{3, 4}, 0},
		{"a change back and a new change", []int64{3, 0, 4}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, t0 := staleSetup(t)
			path := filepath.Join(e.dir, "config", RoutesKey)
			planDoc, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			planInfo, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			instance := e.s.instance
			e.s.instance = func() (string, error) {
				e.s.instance = instance
				for i, g := range tc.gens {
					if g == 0 {
						e.write(filepath.Join("config", RoutesKey), planDoc)
						if err := os.Chtimes(path, planInfo.ModTime(), planInfo.ModTime()); err != nil {
							t.Fatal(err)
						}
					} else {
						e.changeRoutes(g, route("shop.example.com", "/"))
					}
					e.s.checkInputs(t0.Add(time.Duration(i+1) * time.Second))
				}
				return instance()
			}
			if st := e.step(); st.Ready || st.AppliedGeneration != 2 {
				t.Fatalf("status %+v", st)
			}
			clockStartsAt(t, e, t0.Add(time.Duration(tc.first+1)*time.Second))
		})
	}
}

// TestNewPlanStaleFromTheReadOfItsStep: each read of the signature is
// recorded before the next read starts, and the read of a step is the base
// of its plan.
//   - The watch reads changed inputs after the read of a step and before its
//     plan replaces the last one, while Caddy runs the minimal config. The
//     new plan is stale from the first such read.
//   - The watch reads a change before the read of a step, and the step loads
//     those inputs. The new plan is not stale.
//   - The watch reads a change and stops before its judgment. A step then
//     reads newer inputs, and Caddy keeps the last full config, because the
//     admin socket does not answer. Then the watch judges. The clock starts
//     at the read of the watch, not at the later read of the step.
func TestNewPlanStaleFromTheReadOfItsStep(t *testing.T) {
	t.Run("two changes after the read", func(t *testing.T) {
		e, t0 := staleSetup(t)
		sig := e.s.readSignature(true, t0)
		e.changeRoutes(3, route("shop.example.com", "/"))
		e.s.checkInputs(t0.Add(time.Second))
		e.changeRoutes(4, route("shop.example.com", "/"))
		e.s.checkInputs(t0.Add(2 * time.Second))
		e.s.stepAfterRead(context.Background(), t0, sig)
		clockStartsAt(t, e, t0.Add(time.Second))
	})
	t.Run("a change before the read", func(t *testing.T) {
		e, t0 := staleSetup(t)
		e.changeRoutes(3, route("shop.example.com", "/"))
		e.s.checkInputs(t0)
		e.clock = t0.Add(time.Second)
		if st := e.step(); !st.Ready || st.AppliedGeneration != 3 || e.s.RestartWanted(e.clock.Add(time.Hour)) {
			t.Fatalf("status %+v", st)
		}
	})
	t.Run("a step between the read and the judgment of the watch", func(t *testing.T) {
		errTimeout := errors.New("context deadline exceeded")
		e, c := setup(t)
		e.served["shop.example.com"] = c.sum
		if st := e.step(); !st.Ready {
			t.Fatalf("status %+v", st)
		}
		t1 := e.clock.Add(time.Second)
		e.changeRoutes(2, route("shop.example.com", "/"))
		e.s.readSignature(false, t1)
		e.changeRoutes(3, route("shop.example.com", "/"))
		e.clock = t1.Add(time.Second)
		e.admin.loadErr, e.admin.hasIDErr = errTimeout, errTimeout
		if st := e.step(); st.Ready || st.AppliedGeneration != 1 {
			t.Fatalf("status %+v", st)
		}
		e.s.judgeInputs(t1)
		clockStartsAt(t, e, t1)
	})
}

// TestWatchJudgesAtTheEndOfItsRead: the certificate of a host ends while
// the input watch reads the signature of the inputs. The watch judges the
// validity at the end of its read: it ends Ready, it marks the host
// Invalid, also in the status file, and the change clock starts at the end
// of the certificate.
func TestWatchJudgesAtTheEndOfItsRead(t *testing.T) {
	end := time.Date(2026, 11, 26, 12, 0, 10, 0, time.UTC)
	e, _ := expiringSetup(t, end)
	if st := e.step(); !st.Ready {
		t.Fatalf("status %+v", st)
	}
	read := e.s.readSig
	e.s.readSig = func() string {
		e.clock = end
		return read()
	}
	e.s.checkInputs(end.Add(-time.Millisecond))
	st := e.s.Status()
	if h := hostState(st, "shop.example.com"); st.Ready || h.TLS != TLSInvalid {
		t.Fatalf("host %+v status %+v", h, st)
	}
	var file Status
	raw, err := os.ReadFile(filepath.Join(e.dir, "status", "status.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &file); err != nil || file.Ready || hostState(file, "shop.example.com").TLS != TLSInvalid {
		t.Fatalf("status file %s %v", raw, err)
	}
	clockStartsAt(t, e, end)
}

// TestCaddyProbesArePinned: the probes of the Caddy container, from which
// the deploy change builds the pod spec. A necessary change ends a process
// within about 37 s (a poll, RestartAfter, two failures and the grace
// period), and a container start has 120 s until Caddy listens.
func TestCaddyProbesArePinned(t *testing.T) {
	sp, lp := CaddyStartupProbe(), CaddyLivenessProbe()
	if sp != (Probe{PeriodSeconds: 2, TimeoutSeconds: 1, FailureThreshold: 60}) {
		t.Errorf("startup probe %+v", sp)
	}
	if lp != (Probe{InitialDelaySeconds: 5, PeriodSeconds: 5, TimeoutSeconds: 1, FailureThreshold: 2, TerminationGracePeriodSeconds: 5}) {
		t.Errorf("liveness probe %+v", lp)
	}
	sec := func(n int32) time.Duration { return time.Duration(n) * time.Second }
	if b := DefaultPoll + DefaultRestartAfter + sec(lp.PeriodSeconds*lp.FailureThreshold+lp.TerminationGracePeriodSeconds); b != 37*time.Second {
		t.Errorf("a necessary change ends a process after %s", b)
	}
	if b := sec(sp.PeriodSeconds * sp.FailureThreshold); b != 120*time.Second {
		t.Errorf("a container start has %s", b)
	}
}

// kubeletRun runs the probes of a Caddy container that started at t0 as
// the kubelet does, on the clock of the env, one second at a time for d,
// with a step of the sidecar at each poll. listens is the startup probe (a
// TCP connect to the HTTP port of Caddy). Without a startup probe, the
// liveness probe runs from its initial delay. events run at their offsets
// from t0. It returns the offset at which the kubelet ends the container,
// or -1.
func (e *env) kubeletRun(t0 time.Time, d time.Duration, startupProbe bool, listens func() bool, events map[time.Duration]func()) time.Duration {
	sec := func(n int32) time.Duration { return time.Duration(n) * time.Second }
	sp, lp := CaddyStartupProbe(), CaddyLivenessProbe()
	started, fails := !startupProbe, 0
	nextStartup, nextLive := sec(sp.InitialDelaySeconds), sec(lp.InitialDelaySeconds)
	for off := time.Duration(0); off <= d; off += time.Second {
		e.clock = t0.Add(off)
		if ev := events[off]; ev != nil {
			ev()
		}
		if off%DefaultPoll == 0 {
			e.step()
		}
		switch {
		case !started && off >= nextStartup:
			nextStartup = off + sec(sp.PeriodSeconds)
			if listens() {
				started, fails = true, 0
				nextLive = max(nextLive, off+time.Second)
			} else if fails++; fails >= int(sp.FailureThreshold) {
				return off
			}
		case started && off >= nextLive:
			nextLive = off + sec(lp.PeriodSeconds)
			if e.livez() == http.StatusOK {
				fails = 0
			} else if fails++; fails >= int(lp.FailureThreshold) {
				return off
			}
		}
	}
	return -1
}

// TestStartupProbeHoldsLivenessBeforeTheKey: the change clock of a Caddy
// process ran out, and the kubelet ended the process. The start command of
// the new container then runs 30 s late (a slow node), so the incarnation
// file still has the key of the old process, and /caddy-livez fails for
// that key. Without a startup probe, the kubelet ends the new container
// before its key. With the startup probe (Caddy listens only after its
// key), it does not, and the new process gets the new config.
func TestStartupProbeHoldsLivenessBeforeTheKey(t *testing.T) {
	for name, startupProbe := range map[string]bool{"without a startup probe": false, "with the startup probe": true} {
		t.Run(name, func(t *testing.T) {
			errTimeout := errors.New("context deadline exceeded")
			e, c := setup(t)
			e.served["shop.example.com"] = c.sum
			e.step()
			e.admin.loadErr, e.admin.hasIDErr = errTimeout, errTimeout
			e.changeRoutes(2, route("shop.example.com", "/"))
			e.s.checkInputs(e.clock)
			e.clock = e.clock.Add(DefaultRestartAfter + DefaultPoll)
			if st := e.step(); !st.RestartWanted {
				t.Fatalf("status %+v", st)
			}
			// The old process is gone, and its key stays in the file.
			e.admin.connRefused = true
			listens := false
			end := e.kubeletRun(e.clock.Add(time.Second), 60*time.Second, startupProbe, func() bool { return listens }, map[time.Duration]func(){
				30 * time.Second: e.admin.restartUnbound,
				31 * time.Second: func() {
					e.admin.loadErr, e.admin.hasIDErr, e.admin.connRefused = nil, nil, false
					listens = true
				},
			})
			if !startupProbe {
				if end < 0 || end >= 30*time.Second {
					t.Fatalf("the container ends at %s", end)
				}
				return
			}
			if end >= 0 {
				t.Fatalf("the container ends at %s", end)
			}
			if st := e.s.Status(); !st.Ready || st.AppliedGeneration != 2 {
				t.Fatalf("status %+v", st)
			}
		})
	}
}

// TestSignatureReadsGoOneAtATime: a read of the input watch waits while the
// read of a step runs. So the records are in the order of the reads, and
// the read of the step is the base of its plan before a later read counts
// against it.
func TestSignatureReadsGoOneAtATime(t *testing.T) {
	e, _ := setup(t)
	read := e.s.readSig
	done := make(chan struct{})
	first := true
	e.s.readSig = func() string {
		if first {
			first = false
			go func() {
				e.s.readSignature(false, e.clock)
				close(done)
			}()
			select {
			case <-done:
				t.Error("a read of the watch ran during the read of the step")
			case <-time.After(100 * time.Millisecond):
			}
		}
		return read()
	}
	e.s.readSignature(true, e.clock)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the read of the watch does not end")
	}
}

// TestSignatureRecordHoldsTheReadLock: the record of a read waits for mu,
// and the read keeps sigMu until its record is done. So a second read
// cannot start between the read and the record of the first one, and the
// records stay in the order of the reads.
func TestSignatureRecordHoldsTheReadLock(t *testing.T) {
	e, _ := setup(t)
	read := e.s.readSig
	firstRead, secondRead := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	e.s.readSig = func() string {
		switch calls.Add(1) {
		case 1:
			close(firstRead)
		case 2:
			close(secondRead)
		}
		return read()
	}
	done := make(chan struct{}, 2)
	e.s.mu.Lock()
	go func() {
		e.s.readSignature(false, e.clock)
		done <- struct{}{}
	}()
	<-firstRead
	go func() {
		e.s.readSignature(false, e.clock)
		done <- struct{}{}
	}()
	select {
	case <-secondRead:
		t.Error("a second read started while the first read waited for its record")
	case <-time.After(100 * time.Millisecond):
	}
	e.s.mu.Unlock()
	for range 2 {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("a read does not end")
		}
	}
}

func TestPreviewWithoutThumbprint(t *testing.T) {
	e, c := setup(t)
	h := "web.1store.preview.invalid"
	p := makeCert(t, h, 1002, e.clock.Add(90*24*time.Hour))
	e.served[h] = p.sum
	e.served["shop.example.com"] = c.sum
	e.routes(2, route(h, "/"), route("shop.example.com", "/"))
	e.write("certs/"+h+".pem", p.pem)
	e.remove("certs/thumbprint")
	st := e.step()
	if !st.Ready || st.Config != ConfigFull || len(st.Hosts) != 1 || hostState(st, h).TLS != TLSServing || bytes.Contains(e.admin.loads[0], []byte("shop.example.com")) {
		t.Fatalf("preview bootstrap %+v", st)
	}
	e.write("certs/thumbprint", []byte(testThumbprint))
	st = e.step()
	if !st.Ready || len(st.Hosts) != 2 || hostState(st, "shop.example.com").TLS != TLSServing || hostState(st, h).TLS != TLSServing {
		t.Fatalf("ACME coexistence %+v", st)
	}
}
