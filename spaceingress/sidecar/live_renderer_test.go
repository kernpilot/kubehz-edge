package sidecar

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/kernpilot/kubehz-edge/spaceingress/caddycfg"
	"github.com/kernpilot/kubehz-edge/spaceingress/routes"
)

// TestLiveCaddyRenderer exercises the renderer executable and its watch loop.
// A local test CA stands in for the publisher of the mounted certificates.
// No ACME service or system trust store is involved.
//
// From the module root, with a local IPv4 backend
// address available (see hostAddress), run in an isolated network namespace:
//
//	KUBEHZ_TEST_CADDY=/path/to/caddy go test -count=1 -run '^TestLiveCaddyRenderer$' ./spaceingress/sidecar
func TestLiveCaddyRenderer(t *testing.T) {
	bin := os.Getenv(caddyEnv)
	if bin == "" {
		t.Skipf("set %s to a Caddy binary to run the live test", caddyEnv)
	}
	const host = "shop.example.com"
	const uri = "/app/health?ok=1"
	ip := hostAddress(t)
	dir := t.TempDir()
	renderer := filepath.Join(dir, "space-ingress-render")
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	build := exec.CommandContext(ctx, "go", "build", "-buildvcs=false", "-o", renderer, "../../cmd/space-ingress-render")
	build.Env = append(os.Environ(), "GOPROXY=off")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build renderer: %v\n%s", err, out)
	}
	for _, d := range []string{"config", "certs", "stage", "storage", "status"} {
		requireRenderOK(t, os.Mkdir(filepath.Join(dir, d), 0700))
	}
	write := func(rel string, b []byte) {
		t.Helper()
		tmp := filepath.Join(dir, "next")
		requireRenderOK(t, os.WriteFile(tmp, b, 0600))
		requireRenderOK(t, os.Rename(tmp, filepath.Join(dir, rel)))
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	requireRenderOK(t, err)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s %s %s", r.Host, r.URL.RequestURI(), r.Header.Get("X-Forwarded-Proto"))
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	doc, err := routes.Marshal(routes.Document{
		APIVersion: routes.APIVersion, Space: testSpace, Generation: 1,
		Routes: []routes.Route{{
			Host: host, Path: "/app", PathType: routes.PathPrefix, Options: routes.DefaultOptions(),
			Backend: routes.Backend{ClusterIP: ip, Port: int32(ln.Addr().(*net.TCPAddr).Port)},
		}},
	})
	requireRenderOK(t, err)
	write(filepath.Join("config", RoutesKey), doc)
	write("certs/thumbprint", []byte(testThumbprint))
	write("certs/generation", []byte("1"))
	inc := filepath.Join(dir, "incarnation")
	l := caddycfg.Layout{
		AdminSocket: filepath.Join(dir, "admin.sock"),
		CertFolder:  filepath.Join(dir, "stage"),
		StorageRoot: filepath.Join(dir, "storage"),
		HTTPPort:    freePort(t), HTTPSPort: freePort(t),
	}
	startCaddy(t, bin, dir, l, inc, 0, 0, true, nil)
	status := filepath.Join(dir, "status", "status.json")
	cmd := exec.Command(renderer,
		"--space", testSpace, "--routes-file", filepath.Join(dir, "config", RoutesKey),
		"--certs-dir", filepath.Join(dir, "certs"), "--stage-dir", l.CertFolder,
		"--service-cidr", ip+"/32", "--status-file", status,
		"--admin-socket", l.AdminSocket, "--incarnation", inc, "--storage-root", l.StorageRoot,
		"--http-port", strconv.Itoa(l.HTTPPort), "--https-port", strconv.Itoa(l.HTTPSPort),
		"--health-addr", fmt.Sprintf("127.0.0.1:%d", freePort(t)), "--poll", "200ms")
	cmd.Stderr = os.Stderr
	requireRenderOK(t, cmd.Start())
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	wait := func(generation int64) {
		t.Helper()
		var s Status
		for until := time.Now().Add(10 * time.Second); time.Now().Before(until); time.Sleep(50 * time.Millisecond) {
			b, err := os.ReadFile(status)
			if err == nil && json.Unmarshal(b, &s) == nil && s.Ready && s.AppliedGeneration == 1 && s.AppliedCertGeneration == generation {
				return
			}
		}
		t.Fatalf("timed out waiting for certificate generation %d, status %+v", generation, s)
	}

	roots, issue := rendererTestCA(t, host)
	client := http.Client{
		Timeout:       3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			// Every request must see the current leaf on a fresh connection.
			DisableKeepAlives: true,
			TLSClientConfig:   &tls.Config{ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS12},
		},
	}
	check := func(scheme, h, path string, code int, body string, serial int64) {
		t.Helper()
		port := l.HTTPPort
		if scheme == "https" {
			port = l.HTTPSPort
		}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, fmt.Sprintf("%s://127.0.0.1:%d%s", scheme, port, path), nil)
		requireRenderOK(t, err)
		req.Host = h
		resp, err := client.Do(req)
		requireRenderOK(t, err)
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(resp.Body)
		requireRenderOK(t, err)
		if resp.StatusCode != code || (body != "" && string(b) != body) || (code == 308 && resp.Header.Get("Location") != "https://"+host+path) {
			t.Fatalf("%s %s%s got %d %q %q", scheme, h, path, resp.StatusCode, b, resp.Header.Get("Location"))
		}
		if serial > 0 && (resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 || resp.TLS.PeerCertificates[0].SerialNumber.Int64() != serial) {
			t.Fatalf("expected a verified TLS chain with leaf serial %d", serial)
		}
	}
	wait(1)
	check("http", host, uri, 308, "", 0)
	check("http", "unknown.example.com", uri, 404, "", 0)
	for serial := int64(1); serial <= 2; serial++ {
		// Exercise the HTTP-01 responder both before publication and at rotation.
		const tok = "Tok_en-0123456789abcdef"
		check("http", host, "/.well-known/acme-challenge/"+tok, 200, tok+"."+testThumbprint, 0)
		write("certs/"+host+".pem", issue(serial))
		write("certs/generation", []byte(strconv.FormatInt(serial+1, 10)))
		wait(serial + 1)
		check("https", host, uri, 200, host+" "+uri+" https", serial)
		check("https", host, "/appx", 404, "", serial)
	}
}

func requireRenderOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func rendererTestCA(t *testing.T, host string) (*x509.CertPool, func(int64) []byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	requireRenderOK(t, err)
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(100), Subject: pkix.Name{CommonName: "Offline test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(2 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	requireRenderOK(t, err)
	ca, err = x509.ParseCertificate(der)
	requireRenderOK(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return roots, func(serial int64) []byte {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		requireRenderOK(t, err)
		leaf := &x509.Certificate{
			SerialNumber: big.NewInt(serial), DNSNames: []string{host},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		cert, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
		requireRenderOK(t, err)
		k, err := x509.MarshalECPrivateKey(key)
		requireRenderOK(t, err)
		return append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}),
			pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: k})...)
	}
}
