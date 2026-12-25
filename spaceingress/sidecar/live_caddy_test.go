package sidecar

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/kernpilot/kubehz-edge/spaceingress/caddycfg"
	"github.com/kernpilot/kubehz-edge/spaceingress/routes"
)

// The live test runs a real Caddy binary. It is skipped unless
// KUBEHZ_TEST_CADDY names the binary.
const caddyEnv = "KUBEHZ_TEST_CADDY"

// freePort returns a TCP port that is free now.
func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	return ln.Addr().(*net.TCPAddr).Port
}

// hostAddress returns an IPv4 address of this machine that is not loopback
// or link-local: a route backend cannot be a loopback address.
func hostAddress(t *testing.T) string {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip := n.IP.To4()
		if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			continue
		}
		return ip.String()
	}
	t.Skip("no IPv4 address outside loopback for the backend")
	return ""
}

type caddyProc struct {
	bin string
	dir string
	// key is the key that the start command of this process wrote.
	key string
	// done is closed when the process has exited.
	done chan struct{}
}

// slowCaddy is a Caddy binary that starts delay seconds late, as a slow
// container start: the key is in the file, and the socket is not there.
const slowCaddy = "#!/bin/sh\nsleep \"$CADDY_DELAY\"\nexec \"$CADDY_BIN\" \"$@\"\n"

// startCaddy starts Caddy with the start command of the container
// (caddycfg.StartCommand) and the incarnation file inc. It returns when the
// new key is in the file and, with wait, when Caddy runs its startup
// config. pre is a late start of the start command, so the file keeps the
// old key until then, and delay a late start of Caddy after the key (whole
// seconds). whileOld runs again and again while the file has the old key.
func startCaddy(t *testing.T, bin, dir string, l caddycfg.Layout, inc string, pre, delay time.Duration, wait bool, whileOld func()) *caddyProc {
	t.Helper()
	startup, err := caddycfg.Startup(l)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "startup.json")
	if err := os.WriteFile(cfgPath, startup, 0o644); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, fmt.Sprintf("caddy-%d.log", time.Now().UnixNano()))
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	caddy := bin
	if delay > 0 {
		caddy = filepath.Join(dir, "slow-caddy")
		if err := os.WriteFile(caddy, []byte(slowCaddy), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	argv, err := caddycfg.StartCommand(caddy, inc, cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if pre > 0 {
		argv = append([]string{"/bin/sh", "-c", `sleep "$0"; exec "$@"`, strconv.Itoa(int(pre / time.Second))}, argv...)
	}
	old := keyIn(inc)
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = []string{
		"HOME=" + dir,
		"XDG_CONFIG_HOME=" + filepath.Join(dir, "xdg-config"),
		"XDG_DATA_HOME=" + filepath.Join(dir, "xdg-data"),
		"PATH=/usr/bin:/bin",
		"CADDY_BIN=" + bin,
		"CADDY_DELAY=" + strconv.Itoa(int(delay/time.Second)),
	}
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	p := &caddyProc{bin: bin, dir: dir, done: make(chan struct{})}
	go func() {
		_ = cmd.Wait()
		_ = logFile.Close()
		close(p.done)
	}()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-p.done
		if t.Failed() {
			b, _ := os.ReadFile(logPath)
			t.Logf("caddy log:\n%s", b)
		}
	})
	deadline := time.Now().Add(15 * time.Second)
	for p.key = keyIn(inc); p.key == "" || p.key == old; p.key = keyIn(inc) {
		if time.Now().After(deadline) {
			t.Fatal("the start command wrote no new key")
		}
		if whileOld != nil {
			whileOld()
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !wait {
		return p
	}
	a := NewAdmin(l.AdminSocket, inc)
	ctx := withProcessKey(context.Background(), p.key)
	for time.Now().Before(deadline) {
		ok, err := a.HasID(ctx, caddycfg.ServerID(caddycfg.StartupMarker, "http"))
		if err == nil && ok {
			return p
		}
		time.Sleep(100 * time.Millisecond)
	}
	b, _ := os.ReadFile(logPath)
	t.Fatalf("caddy did not start:\n%s", b)
	return nil
}

func (p *caddyProc) validate(t *testing.T, cfg []byte) {
	t.Helper()
	path := filepath.Join(p.dir, fmt.Sprintf("validate-%d.json", time.Now().UnixNano()))
	if err := os.WriteFile(path, cfg, 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(p.bin, "validate", "--config", path)
	cmd.Env = []string{"HOME=" + p.dir, "XDG_CONFIG_HOME=" + filepath.Join(p.dir, "xdg-config"), "XDG_DATA_HOME=" + filepath.Join(p.dir, "xdg-data"), "PATH=/usr/bin:/bin"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("caddy validate: %v\n%s", err, out)
	}
}

func TestLiveCaddy(t *testing.T) {
	bin := os.Getenv(caddyEnv)
	if bin == "" {
		t.Skipf("set %s to a Caddy binary to run the live test", caddyEnv)
	}
	backendIP := hostAddress(t)
	// A strict umask: the staged files must keep the group read.
	oldMask := syscall.Umask(0o077)
	t.Cleanup(func() { syscall.Umask(oldMask) })
	dir := t.TempDir()
	for _, d := range []string{"config", "certs", "stage", "storage", "status"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	inc := filepath.Join(dir, "caddy-incarnation")
	l := caddycfg.Layout{
		AdminSocket: filepath.Join(dir, "admin.sock"),
		CertFolder:  filepath.Join(dir, "stage"),
		StorageRoot: filepath.Join(dir, "storage"),
		HTTPPort:    freePort(t),
		HTTPSPort:   freePort(t),
	}

	// The backend answers with what it got.
	ln, err := net.Listen("tcp", net.JoinHostPort(backendIP, "0"))
	if err != nil {
		t.Fatal(err)
	}
	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"path":   r.URL.Path,
			"xff":    strings.Join(r.Header.Values("X-Forwarded-For"), ","),
			"xrip":   strings.Join(r.Header.Values("X-Real-Ip"), ","),
			"proto":  strings.Join(r.Header.Values("X-Forwarded-Proto"), ","),
			"fwd":    strings.Join(r.Header.Values("Forwarded"), ","),
			"xfport": strings.Join(r.Header.Values("X-Forwarded-Port"), ","),
			"xfssl":  strings.Join(r.Header.Values("X-Forwarded-Ssl"), ","),
			"xfcc":   strings.Join(r.Header.Values("X-Forwarded-Client-Cert"), ","),
			"xfsrv":  strings.Join(r.Header.Values("X-Forwarded-Server"), ","),
			"xfany":  strings.Join(r.Header.Values("X-Forwarded-Custom"), ","),
			"xfh":    strings.Join(r.Header.Values("X-Forwarded-Host"), ","),
		})
	}))
	_ = backend.Listener.Close()
	backend.Listener = ln
	backend.Start()
	defer backend.Close()
	bport, err := strconv.Atoi(strings.TrimPrefix(backend.URL[strings.LastIndex(backend.URL, ":"):], ":"))
	if err != nil {
		t.Fatal(err)
	}

	caddy := startCaddy(t, bin, dir, l, inc, 0, 0, true, nil)

	write := func(t *testing.T, rel string, b []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, rel), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	be := routes.Backend{ClusterIP: backendIP, Port: int32(bport)}
	writeRoutes := func(t *testing.T, gen int64, rs ...routes.Route) {
		t.Helper()
		b, err := routes.Marshal(routes.Document{APIVersion: routes.APIVersion, Space: testSpace, Generation: gen, Routes: rs})
		if err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join("config", RoutesKey), b)
	}
	rt := func(host, path string, pt routes.PathType) routes.Route {
		return routes.Route{Host: host, Path: path, PathType: pt, Backend: be, Options: routes.DefaultOptions()}
	}
	// plain.example.net has sslRedirect false: the tenant's choice of plain
	// HTTP. pending.example.org has no certificate and the default
	// sslRedirect, so it only redirects.
	docRoutes := func() []routes.Route {
		plain := rt("plain.example.net", "/api", routes.PathPrefix)
		plain.Options.SSLRedirect = false
		return []routes.Route{rt("shop.example.com", "/", routes.PathPrefix), plain, rt("pending.example.org", "/", routes.PathPrefix)}
	}
	writeRoutes(t, 1, docRoutes()...)
	write(t, "certs/thumbprint", []byte(testThumbprint))
	write(t, "certs/generation", []byte("1"))
	// A certificate names exactly its host. The SNI policy keeps every
	// other name off the TLS listener (unit test: a certificate with more
	// names is not usable).
	c1 := makeCert(t, "shop.example.com", 4242, time.Now().Add(time.Hour))
	write(t, "certs/shop.example.com.pem", c1.pem)

	s, err := New(Config{
		Space:        testSpace,
		RoutesFile:   filepath.Join(dir, "config", RoutesKey),
		CertsDir:     filepath.Join(dir, "certs"),
		StageDir:     filepath.Join(dir, "stage"),
		StatusFile:   filepath.Join(dir, "status", "status.json"),
		ServiceCIDRs: []netip.Prefix{netip.PrefixFrom(netip.MustParseAddr(backendIP), 32)},
		Layout:       l,
		// Short, so the restart case below is quick. Each other change
		// is confirmed in less time.
		RestartAfter: 5 * time.Second,
		Logf:         t.Logf,
	}, NewAdmin(l.AdminSocket, inc))
	if err != nil {
		t.Fatal(err)
	}
	waitFor := func(t *testing.T, what string, cond func(Status) bool) Status {
		t.Helper()
		deadline := time.Now().Add(15 * time.Second)
		for {
			s.Step(context.Background())
			st := s.Status()
			if cond(st) {
				return st
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: status %+v", what, st)
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	waitFor(t, "ready", func(st Status) bool { return st.Ready })
	// The group can connect to the admin socket, so the sidecar can run
	// under another UID than Caddy.
	socketMode := func(t *testing.T) {
		t.Helper()
		info, err := os.Lstat(l.AdminSocket)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0o220 {
			t.Fatalf("admin socket mode %v", info.Mode())
		}
	}
	socketMode(t)
	// The key of the Caddy process: the start command wrote it.
	firstKey := caddy.key

	httpClient := &http.Client{
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	httpGet := func(t *testing.T, host, path string, hdr map[string]string) (int, http.Header, string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d%s", l.HTTPPort, path), nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, resp.Header, string(b)
	}
	tlsDial := func(sni string) (*tls.Conn, error) {
		d := &net.Dialer{Timeout: 5 * time.Second}
		return tls.DialWithDialer(d, "tcp", fmt.Sprintf("127.0.0.1:%d", l.HTTPSPort), &tls.Config{
			ServerName: sni, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12,
		})
	}
	// X-Forwarded-Custom is on no list: the delete is a prefix rule.
	hostile := map[string]string{
		"X-Forwarded-For": "203.0.113.7", "X-Real-Ip": "203.0.113.8", "X-Forwarded-Proto": "https",
		"Forwarded": "for=203.0.113.9;proto=https", "X-Forwarded-Port": "443", "X-Forwarded-Ssl": "on",
		"X-Forwarded-Client-Cert": "Hash=00", "X-Forwarded-Server": "evil", "X-Forwarded-Custom": "1",
		"X-Forwarded-Host": "evil.example",
	}
	noClientHeaders := func(t *testing.T, got map[string]string, host string) {
		t.Helper()
		for _, k := range []string{"fwd", "xfport", "xfssl", "xfcc", "xfsrv", "xfany"} {
			if got[k] != "" {
				t.Errorf("the backend got %s %q", k, got[k])
			}
		}
		if got["xfh"] != host {
			t.Errorf("X-Forwarded-Host %q", got["xfh"])
		}
	}

	t.Run("caddy validate", func(t *testing.T) {
		p, err := s.plan(time.Now())
		if err != nil || p.kind != ConfigFull {
			t.Fatalf("plan %v", err)
		}
		caddy.validate(t, p.config)
		m, err := caddycfg.Minimal(testThumbprint, "m1", l)
		if err != nil {
			t.Fatal(err)
		}
		caddy.validate(t, m)
		st, err := caddycfg.Startup(l)
		if err != nil {
			t.Fatal(err)
		}
		caddy.validate(t, st)
	})

	t.Run("plain http by the tenant's choice, hostile forwarded headers", func(t *testing.T) {
		code, _, body := httpGet(t, "plain.example.net", "/api/items", hostile)
		var got map[string]string
		if code != 200 || json.Unmarshal([]byte(body), &got) != nil {
			t.Fatalf("%d %s", code, body)
		}
		if got["path"] != "/api/items" || got["xff"] != "127.0.0.1" || got["xrip"] != "127.0.0.1" || got["proto"] != "http" {
			t.Fatalf("the backend got %v", got)
		}
		noClientHeaders(t, got, "plain.example.net")
	})

	t.Run("a host without a certificate only redirects", func(t *testing.T) {
		code, hdr, _ := httpGet(t, "pending.example.org", "/a?b=1", hostile)
		if code != 308 || hdr.Get("Location") != "https://pending.example.org/a?b=1" {
			t.Fatalf("%d %q", code, hdr.Get("Location"))
		}
	})

	t.Run("staged files keep the group read", func(t *testing.T) {
		entries, err := os.ReadDir(filepath.Join(dir, "stage"))
		if err != nil || len(entries) != 1 {
			t.Fatalf("stage %v %v", entries, err)
		}
		info, err := os.Stat(filepath.Join(dir, "stage", entries[0].Name(), "shop.example.com.pem"))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != stagedFileMode {
			t.Fatalf("mode %v", info.Mode())
		}
	})

	t.Run("paths match case-sensitive and by element", func(t *testing.T) {
		for _, p := range []string{"/API", "/apix", "/"} {
			if code, _, _ := httpGet(t, "plain.example.net", p, nil); code != 404 {
				t.Errorf("%s: %d", p, code)
			}
		}
		if code, _, _ := httpGet(t, "plain.example.net", "/api", nil); code != 200 {
			t.Errorf("/api: %d", code)
		}
	})

	t.Run("redirect to https for a host with a certificate", func(t *testing.T) {
		code, hdr, _ := httpGet(t, "shop.example.com", "/a/b?c=1", nil)
		if code != 308 || hdr.Get("Location") != "https://shop.example.com/a/b?c=1" {
			t.Fatalf("%d %q", code, hdr.Get("Location"))
		}
	})

	t.Run("https serves the certificate of the Secret", func(t *testing.T) {
		conn, err := tlsDial("shop.example.com")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		if got := conn.ConnectionState().PeerCertificates[0].SerialNumber.String(); got != "4242" {
			t.Fatalf("serial %s", got)
		}
		tr := &http.Transport{TLSClientConfig: &tls.Config{ServerName: "shop.example.com", InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}}
		defer tr.CloseIdleConnections()
		req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("https://127.0.0.1:%d/x", l.HTTPSPort), nil)
		req.Host = "shop.example.com"
		for k, v := range hostile {
			req.Header.Set(k, v)
		}
		resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		var got map[string]string
		if err := json.NewDecoder(resp.Body).Decode(&got); err != nil || resp.StatusCode != 200 {
			t.Fatalf("%d %v", resp.StatusCode, err)
		}
		if got["proto"] != "https" || got["xff"] != "127.0.0.1" {
			t.Fatalf("the backend got %v", got)
		}
		noClientHeaders(t, got, "shop.example.com")
	})

	t.Run("no certificate for a host without one, or without a name", func(t *testing.T) {
		for _, sni := range []string{"plain.example.net", "pending.example.org", "unknown.example.com", ""} {
			conn, err := tlsDial(sni)
			if err == nil {
				leaf := conn.ConnectionState().PeerCertificates
				_ = conn.Close()
				t.Errorf("SNI %q: a handshake with %d certificates", sni, len(leaf))
			}
		}
	})

	t.Run("challenge answer for any host", func(t *testing.T) {
		tok := "Tok_en-0123456789abcdef"
		for _, host := range []string{"shop.example.com", "plain.example.net", "pending.example.org", "unknown.example.com"} {
			code, _, body := httpGet(t, host, "/.well-known/acme-challenge/"+tok, nil)
			if code != 200 || body != tok+"."+testThumbprint {
				t.Errorf("%s: %d %q", host, code, body)
			}
		}
		for _, p := range []string{"/.well-known/acme-challenge/short", "/.well-known/acme-challenge/" + tok + "/x", "/.well-known/acme-challenge/"} {
			if code, _, _ := httpGet(t, "shop.example.com", p, nil); code != 404 {
				t.Errorf("%s: %d", p, code)
			}
		}
	})

	t.Run("unknown host gets 404", func(t *testing.T) {
		if code, _, _ := httpGet(t, "unknown.example.com", "/", nil); code != 404 {
			t.Fatalf("%d", code)
		}
	})

	t.Run("a certificate-only change is served", func(t *testing.T) {
		c2 := makeCert(t, "shop.example.com", 4343, time.Now().Add(2*time.Hour))
		write(t, "certs/shop.example.com.pem", c2.pem)
		write(t, "certs/generation", []byte("2"))
		waitFor(t, "the new certificate", func(st Status) bool {
			return st.Ready && st.AppliedCertGeneration == 2 && hostState(st, "shop.example.com").Serial == "4343"
		})
		conn, err := tlsDial("shop.example.com")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		if got := conn.ConnectionState().PeerCertificates[0].SerialNumber.String(); got != "4343" {
			t.Fatalf("serial %s", got)
		}
	})

	t.Run("a certificate that also names another host is not used", func(t *testing.T) {
		// Caddy would file this certificate under shop.example.com too.
		over := makeCert(t, "pending.example.org", 4444, time.Now().Add(time.Hour), "shop.example.com")
		write(t, "certs/pending.example.org.pem", over.pem)
		waitFor(t, "the invalid certificate", func(st Status) bool {
			return st.Ready && hostState(st, "pending.example.org").TLS == TLSInvalid
		})
		conn, err := tlsDial("shop.example.com")
		if err != nil {
			t.Fatal(err)
		}
		serial := conn.ConnectionState().PeerCertificates[0].SerialNumber.String()
		_ = conn.Close()
		if serial != "4343" {
			t.Fatalf("shop.example.com got the serial %s", serial)
		}
		if conn, err := tlsDial("pending.example.org"); err == nil {
			_ = conn.Close()
			t.Fatal("a handshake for pending.example.org")
		}
		if err := os.Remove(filepath.Join(dir, "certs", "pending.example.org.pem")); err != nil {
			t.Fatal(err)
		}
		waitFor(t, "the certificate is gone", func(st Status) bool {
			return st.Ready && hostState(st, "pending.example.org").TLS == TLSPending
		})
	})

	t.Run("caddy refuses a bad config and keeps the old one", func(t *testing.T) {
		// The refused config has the admin block of every config of the
		// sidecar. Caddy starts the admin listener of a new config before
		// it loads the apps, also when the load then fails.
		bad := `{"admin":{"listen":"unix/` + l.AdminSocket + `|0220","config":{"persist":false}},` +
			`"apps":{"http":{"servers":{"x":{"listen":[":` + strconv.Itoa(l.HTTPPort) + `"],"routes":[{"handle":[{"handler":"no_such_handler"}]}]}}}}}`
		var refused *RefusalError
		a := NewAdmin(l.AdminSocket, inc)
		ctx := withProcessKey(context.Background(), caddy.key)
		if err := a.Load(ctx, []byte(bad)); !errors.As(err, &refused) || refused.Status != http.StatusBadRequest {
			t.Fatalf("err %v", err)
		}
		if code, _, _ := httpGet(t, "plain.example.net", "/api", nil); code != 200 {
			t.Fatalf("the old config does not serve: %d", code)
		}
		if st := s.Status(); st.Ready {
			ok, err := a.HasID(ctx, caddycfg.ServerID(s.appliedMarker, "http"))
			if err != nil || !ok {
				t.Fatalf("the admin socket after the refusal: %t %v", ok, err)
			}
		}
	})

	t.Run("a refused document gives the minimal config", func(t *testing.T) {
		write(t, filepath.Join("config", RoutesKey), []byte(`{"apiVersion":"kubehz.cloud/routes/v1","space":"bank","generation":5,"routes":[]}`))
		waitFor(t, "the minimal config", func(st Status) bool { return st.Config == ConfigMinimal && !st.Ready })
		if code, _, _ := httpGet(t, "plain.example.net", "/api", nil); code != 404 {
			t.Fatalf("a route of the old document serves: %d", code)
		}
		if _, err := tlsDial("shop.example.com"); err == nil {
			t.Fatal("the minimal config has a TLS listener")
		}
		tok := "Tok_en-0123456789abcdef"
		if code, _, body := httpGet(t, "shop.example.com", "/.well-known/acme-challenge/"+tok, nil); code != 200 || body != tok+"."+testThumbprint {
			t.Fatalf("challenge: %d %q", code, body)
		}
		writeRoutes(t, 6, docRoutes()...)
		waitFor(t, "ready again", func(st Status) bool { return st.Ready && st.AppliedGeneration == 6 })
	})

	t.Run("a restarted caddy gets the config again", func(t *testing.T) {
		// Caddy exits without the sidecar's stop (the exit is the check:
		// the answer can be lost), and the inputs change. The change clock
		// of the old process runs out.
		if err := NewAdmin(l.AdminSocket, inc).Stop(withProcessKey(context.Background(), caddy.key)); err != nil {
			t.Logf("stop: %v", err)
		}
		select {
		case <-caddy.done:
		case <-time.After(10 * time.Second):
			t.Fatal("caddy did not stop")
		}
		plain := docRoutes()[1]
		writeRoutes(t, 7, plain)
		waitFor(t, "a restart for the old process", func(st Status) bool { return st.RestartWanted })
		if !s.livezRestart(time.Now()) {
			t.Fatal("/caddy-livez does not fail for the old process")
		}
		// The new container: its start command runs 2 s late, so the file
		// keeps the key of the old process, and /caddy-livez fails for it.
		// Caddy does not listen on its HTTP port then, so the startup probe
		// (a TCP connect to that port) holds the liveness probe back. Caddy
		// starts 2 s after its key, and the socket is not there before
		// that.
		httpUp := func() bool {
			c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", l.HTTPPort), 200*time.Millisecond)
			if err == nil {
				_ = c.Close()
			}
			return err == nil
		}
		checks := 0
		caddy = startCaddy(t, bin, dir, l, inc, 2*time.Second, 2*time.Second, false, func() {
			checks++
			if !s.livezRestart(time.Now()) {
				t.Fatal("/caddy-livez passes for the key of the old process")
			}
			if httpUp() {
				t.Fatal("caddy listens before its key")
			}
			s.Step(context.Background())
			time.Sleep(100 * time.Millisecond)
		})
		if checks < 5 {
			t.Fatalf("%d checks before the key", checks)
		}
		if caddy.key == firstKey {
			t.Fatal("the new process has the key of the old one")
		}
		for end := time.Now().Add(1500 * time.Millisecond); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
			if s.livezRestart(time.Now()) {
				t.Fatal("/caddy-livez fails before the new process listens")
			}
			s.Step(context.Background())
		}
		// When Caddy first listens on its HTTP port (the startup probe
		// passes), its key is in the file, and /caddy-livez passes.
		for deadline := time.Now().Add(10 * time.Second); !httpUp(); time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("caddy does not listen on its HTTP port")
			}
		}
		if k := keyIn(inc); k != caddy.key || s.livezRestart(time.Now()) {
			t.Fatalf("caddy listens with the key %q (want %q)", k, caddy.key)
		}
		waitFor(t, "ready after the restart", func(st Status) bool { return st.Ready && st.AppliedGeneration == 7 })
		if s.livezRestart(time.Now()) {
			t.Fatal("/caddy-livez fails after the restart")
		}
		socketMode(t)
		if code, _, _ := httpGet(t, "plain.example.net", "/api", nil); code != 200 {
			t.Fatalf("%d", code)
		}
		if code, _, _ := httpGet(t, "shop.example.com", "/", nil); code != 404 {
			t.Fatalf("a route of the old document: %d", code)
		}
	})
}
