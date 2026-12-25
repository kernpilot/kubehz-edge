package caddycfg

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/kernpilot/kubehz-edge/spaceingress/routes"
)

var update = flag.Bool("update", false, "write the golden files")

const testThumbprint = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"

func route(host, path string, t routes.PathType, ip string, port int32) routes.Route {
	return routes.Route{Host: host, Path: path, PathType: t, Backend: routes.Backend{ClusterIP: ip, Port: port}, Options: routes.DefaultOptions()}
}

func testLayout() Layout {
	l := DefaultLayout()
	l.CertFolder = "/run/kubehz/certs-active/certs-0123456789abcdef"
	return l
}

// fullInput has a host with a certificate and the redirect, a host with a
// certificate and no redirect, and a host without a certificate.
func fullInput() Input {
	noRedirect := route("api.example.org", "/v1", routes.PathPrefix, "fd00::20", 9000)
	noRedirect.Options.SSLRedirect = false
	noRedirect.Options.BackendProtocol = routes.ProtocolH2C
	noRedirect.Options.IdleTimeoutSeconds = 300
	noRedirect.Options.ResponseHeaderTimeoutSeconds = 30
	noRedirect.Options.MaxBodyBytes = 1 << 30
	return Input{
		Document: routes.Document{APIVersion: routes.APIVersion, Space: "shop", Generation: 4, Routes: []routes.Route{
			route("shop.example.com", "/", routes.PathPrefix, "10.96.0.10", 80),
			route("shop.example.com", "/api/", routes.PathPrefix, "10.96.0.11", 8080),
			route("shop.example.com", "/api", routes.PathExact, "10.96.0.12", 8080),
			noRedirect,
			route("plain.example.net", "/", routes.PathPrefix, "10.96.0.13", 80),
		}},
		Thumbprint: testThumbprint,
		CertHosts:  map[string]bool{"shop.example.com": true, "api.example.org": true, "unused.example.com": true},
		Marker:     "g0123456789abcdef0123",
		Layout:     testLayout(),
	}
}

// golden compares a config with its golden file. The file is indented, so
// that a diff shows the change.
func golden(t *testing.T, name string, cfg []byte) {
	t.Helper()
	var buf bytes.Buffer
	if err := json.Indent(&buf, cfg, "", "  "); err != nil {
		t.Fatal(err)
	}
	got := buf.Bytes()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run the test with -update to write it)", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s differs from the render; run the test with -update and review the diff", path)
	}
}

func TestGolden(t *testing.T) {
	full, err := Render(fullInput())
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "full.json", full)

	noCert := fullInput()
	noCert.CertHosts = nil
	noCert.Thumbprint = ""
	plain, err := Render(noCert)
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "no-certificate.json", plain)

	minimal, err := Minimal(testThumbprint, "m0123456789abcdef0123", DefaultLayout())
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "minimal.json", minimal)

	startup, err := Startup(DefaultLayout())
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "startup.json", startup)
}

// walk calls fn for each object in v.
func walk(v any, fn func(map[string]any)) {
	switch x := v.(type) {
	case map[string]any:
		fn(x)
		for _, c := range x {
			walk(c, fn)
		}
	case []any:
		for _, c := range x {
			walk(c, fn)
		}
	}
}

// checkInvariants checks what every config must hold, whatever the input.
func checkInvariants(t testing.TB, cfg []byte, in Input) {
	t.Helper()
	if !json.Valid(cfg) {
		t.Fatalf("not JSON: %s", cfg)
	}
	var top map[string]any
	if err := json.Unmarshal(cfg, &top); err != nil {
		t.Fatal(err)
	}
	keys := sortedKeys(top)
	if !reflect.DeepEqual(keys, []string{"admin", "apps", "storage"}) {
		t.Fatalf("top-level keys %v", keys)
	}
	admin := top["admin"].(map[string]any)
	if admin["listen"] != "unix/"+in.Layout.AdminSocket+"|0220" {
		t.Fatalf("admin listens on %v", admin["listen"])
	}
	if admin["config"].(map[string]any)["persist"] != false {
		t.Fatal("the config is saved")
	}
	storage := top["storage"].(map[string]any)
	if len(storage) != 2 || storage["module"] != "file_system" || storage["root"] != in.Layout.StorageRoot {
		t.Fatalf("storage %v", storage)
	}
	apps := top["apps"].(map[string]any)
	for name := range apps {
		if name != "http" && name != "tls" {
			t.Fatalf("app %q", name)
		}
	}
	dials := map[string]bool{}
	for _, r := range in.Document.Routes {
		dials[net.JoinHostPort(r.Backend.ClusterIP, strconv.Itoa(int(r.Backend.Port)))] = true
	}
	allowed := map[string]bool{"subroute": true, "static_response": true, "reverse_proxy": true, "request_body": true, "headers": true}
	walk(apps, func(o map[string]any) {
		if h, ok := o["handler"]; ok && !allowed[h.(string)] {
			t.Fatalf("handler %v", h)
		}
		for _, k := range []string{"root", "file", "issuers", "automation", "import", "dynamic_upstreams", "trusted_proxies", "http3"} {
			if _, ok := o[k]; ok {
				t.Fatalf("key %q in %v", k, o)
			}
		}
		if d, ok := o["dial"]; ok && !dials[d.(string)] {
			t.Fatalf("dial %v is not a backend of the document", d)
		}
		if o["handler"] == "reverse_proxy" {
			req := o["headers"].(map[string]any)["request"].(map[string]any)
			if len(req) != 1 {
				t.Fatalf("the proxy header operations %v", req)
			}
			set := req["set"].(map[string]any)
			for _, h := range []string{"X-Forwarded-For", "X-Real-Ip", "X-Forwarded-Proto"} {
				if _, ok := set[h]; !ok {
					t.Fatalf("the proxy does not set %s", h)
				}
			}
		}
		if o["handler"] == "headers" {
			b, _ := json.Marshal(o)
			if string(b) != `{"handler":"headers","request":{"delete":["Forwarded","X-Forwarded-*","X-Real-Ip"]}}` {
				t.Fatalf("the headers handler %s", b)
			}
		}
		// Every proxy comes after the delete of the client's forwarding
		// headers.
		if hs, ok := o["handle"].([]any); ok {
			for i, h := range hs {
				if h.(map[string]any)["handler"] == "reverse_proxy" && (i == 0 || hs[i-1].(map[string]any)["handler"] != "headers") {
					t.Fatalf("a proxy without the delete before it: %v", hs)
				}
			}
		}
	})
	servers := apps["http"].(map[string]any)["servers"].(map[string]any)
	checkHTTPPolicy(t, servers[HTTPServer].(map[string]any), in)
	tlsHosts := map[string]bool{}
	for _, r := range in.Document.Routes {
		if in.CertHosts[r.Host] {
			tlsHosts[r.Host] = true
		}
	}
	for name, sv := range servers {
		srv := sv.(map[string]any)
		if srv["automatic_https"].(map[string]any)["disable"] != true {
			t.Fatalf("server %s has automatic HTTPS", name)
		}
		for _, p := range srv["protocols"].([]any) {
			if p == "h3" {
				t.Fatalf("server %s has HTTP/3", name)
			}
		}
		pol, hasTLS := srv["tls_connection_policies"]
		switch name {
		case HTTPServer:
			if hasTLS {
				t.Fatal("the HTTP server has TLS")
			}
		case HTTPSServer:
			if len(tlsHosts) == 0 {
				t.Fatal("an HTTPS server without a certificate host")
			}
			ps := pol.([]any)
			if len(ps) != 1 {
				t.Fatalf("policies %v", ps)
			}
			match := ps[0].(map[string]any)["match"].(map[string]any)
			if len(match) != 1 {
				t.Fatalf("the policy matches more than SNI: %v", match)
			}
			var sni []string
			for _, s := range match["sni"].([]any) {
				sni = append(sni, s.(string))
			}
			if !reflect.DeepEqual(sni, sortedKeys(tlsHosts)) {
				t.Fatalf("SNI %v, want %v", sni, sortedKeys(tlsHosts))
			}
			if srv["strict_sni_host"] != true {
				t.Fatal("no strict SNI host check")
			}
		default:
			t.Fatalf("server %q", name)
		}
	}
	if _, ok := servers[HTTPSServer]; ok != (len(tlsHosts) > 0) {
		t.Fatalf("HTTPS server %t, certificate hosts %v", ok, tlsHosts)
	}
	if _, ok := apps["tls"]; ok != (len(tlsHosts) > 0) {
		t.Fatalf("TLS app %t, certificate hosts %v", ok, tlsHosts)
	}
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// checkHTTPPolicy checks the HTTP routes: a route with sslRedirect
// redirects, whatever the certificates, and only a route with sslRedirect
// false is proxied.
func checkHTTPPolicy(t testing.TB, srv map[string]any, in Input) {
	t.Helper()
	redirect := map[string]bool{}
	plain := map[string]bool{}
	for _, r := range in.Document.Routes {
		k := r.Host + " " + PathPattern(r.Path, r.PathType)
		if r.Options.SSLRedirect {
			redirect[k] = true
		} else {
			plain[k] = true
		}
	}
	for _, hr := range srv["routes"].([]any) {
		m, ok := hr.(map[string]any)["match"].([]any)
		if !ok {
			continue
		}
		hosts, ok := m[0].(map[string]any)["host"].([]any)
		if !ok {
			continue
		}
		host := hosts[0].(string)
		for _, sr := range hr.(map[string]any)["handle"].([]any)[0].(map[string]any)["routes"].([]any) {
			srm := sr.(map[string]any)
			sm, ok := srm["match"].([]any)
			if !ok {
				continue
			}
			k := host + " " + sm[0].(map[string]any)["path_regexp"].(map[string]any)["pattern"].(string)
			handle := srm["handle"].([]any)
			last := handle[len(handle)-1].(map[string]any)
			switch {
			case last["handler"] == "reverse_proxy":
				if !plain[k] {
					t.Fatalf("%s is proxied on HTTP, and no route of it has sslRedirect false", k)
				}
			case last["handler"] == "static_response" && last["status_code"] == float64(308):
				if !redirect[k] {
					t.Fatalf("%s redirects, and no route of it has sslRedirect", k)
				}
			default:
				t.Fatalf("%s on HTTP: %v", k, last)
			}
		}
	}
}

func TestInvariants(t *testing.T) {
	in := fullInput()
	cfg, err := Render(in)
	if err != nil {
		t.Fatal(err)
	}
	checkInvariants(t, cfg, in)

	// The certificate host without a route gets no HTTPS name.
	if bytes.Contains(cfg, []byte("unused.example.com")) {
		t.Fatal("a certificate host without a route is in the config")
	}
	// The host without a certificate redirects too: the loss of a
	// certificate never turns on plain HTTP.
	var top map[string]any
	if err := json.Unmarshal(cfg, &top); err != nil {
		t.Fatal(err)
	}
	httpRoutes := top["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)[HTTPServer].(map[string]any)["routes"].([]any)
	byHost := map[string]string{}
	for _, r := range httpRoutes {
		m, ok := r.(map[string]any)["match"].([]any)
		if !ok {
			continue
		}
		host, ok := m[0].(map[string]any)["host"].([]any)
		if !ok {
			continue
		}
		b, _ := json.Marshal(r)
		byHost[host[0].(string)] = string(b)
	}
	if !strings.Contains(byHost["shop.example.com"], `"status_code":308`) || strings.Contains(byHost["shop.example.com"], "reverse_proxy") {
		t.Fatalf("shop.example.com on HTTP: %s", byHost["shop.example.com"])
	}
	if strings.Contains(byHost["api.example.org"], `"status_code":308`) || !strings.Contains(byHost["api.example.org"], "reverse_proxy") {
		t.Fatalf("api.example.org on HTTP: %s", byHost["api.example.org"])
	}
	if !strings.Contains(byHost["plain.example.net"], `"status_code":308`) || strings.Contains(byHost["plain.example.net"], "reverse_proxy") {
		t.Fatalf("plain.example.net on HTTP: %s", byHost["plain.example.net"])
	}

	for _, tc := range []struct {
		name string
		in   Input
	}{
		{"no certificate", func() Input { i := fullInput(); i.CertHosts = nil; return i }()},
		{"no route", func() Input { i := fullInput(); i.Document.Routes = nil; return i }()},
	} {
		cfg, err := Render(tc.in)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		checkInvariants(t, cfg, tc.in)
	}
	for _, fn := range []func() ([]byte, error){
		func() ([]byte, error) { return Minimal(testThumbprint, "m1", DefaultLayout()) },
		func() ([]byte, error) { return Startup(DefaultLayout()) },
	} {
		cfg, err := fn()
		if err != nil {
			t.Fatal(err)
		}
		checkInvariants(t, cfg, Input{Layout: DefaultLayout()})
		if bytes.Contains(cfg, []byte("reverse_proxy")) || bytes.Contains(cfg, []byte(`"tls"`)) {
			t.Fatalf("a minimal config with a proxy or TLS: %s", cfg)
		}
	}
}

func TestRenderRefuses(t *testing.T) {
	bad := []func(*Input){
		func(i *Input) { i.Document.Routes[0].Host = "app.kubehz.cloud" },
		func(i *Input) { i.Document.Routes[0].Host = "shop.k7m4.kubehz.page" },
		func(i *Input) { i.Document.Routes[0].Path = "/a*" },
		func(i *Input) { i.Document.Routes[0].Path = "/.well-known/acme-challenge/x" },
		func(i *Input) { i.Document.Routes[0].Backend.ClusterIP = "127.0.0.1" },
		func(i *Input) { i.Document.Routes[0].Options.MaxBodyBytes = 0 },
		func(i *Input) { i.Thumbprint = "short" },
		func(i *Input) { i.Thumbprint = testThumbprint + "}" },
		func(i *Input) { i.Marker = "" },
		func(i *Input) { i.Marker = "G1" },
		func(i *Input) { i.Marker = "a{b" },
		func(i *Input) { i.Layout.AdminSocket = "relative.sock" },
		func(i *Input) { i.Layout.CertFolder = "/run/{env.HOME}" },
		func(i *Input) { i.Layout.HTTPSPort = i.Layout.HTTPPort },
		func(i *Input) { i.Layout.HTTPPort = 0 },
		func(i *Input) { i.Layout.StorageRoot = "/" + strings.Repeat("a", MaxLayoutPath) },
		func(i *Input) { i.Layout.StorageRoot = "/run/a\x01b" },
		func(i *Input) { i.Layout.StorageRoot = `/run/a"b` },
		func(i *Input) { i.Layout.AdminSocket = "/run/a b.sock" },
		func(i *Input) { i.Layout.CertFolder = `/run/a\b` },
		func(i *Input) { i.Layout.CertFolder = "/run/\u00e9" },
		func(i *Input) { i.Layout.CertFolder = "/run/a\x7f" },
	}
	for n, f := range bad {
		in := fullInput()
		f(&in)
		if _, err := Render(in); err == nil {
			t.Errorf("case %d: accepted", n)
		}
	}
	if _, err := Minimal("bad", "m1", DefaultLayout()); err == nil {
		t.Error("Minimal accepted a bad thumbprint")
	}
	if _, err := Minimal("", "M", DefaultLayout()); err == nil {
		t.Error("Minimal accepted a bad marker")
	}
}

func TestPathPattern(t *testing.T) {
	cases := []struct {
		path      string
		t         routes.PathType
		match, no []string
	}{
		{"/", routes.PathPrefix, []string{"/", "/a", "/a/b/"}, []string{""}},
		{"/", routes.PathExact, []string{"/"}, []string{"/a"}},
		{"/api", routes.PathPrefix, []string{"/api", "/api/", "/api/v1"}, []string{"/apis", "/API", "/ap", "/x/api"}},
		{"/api/", routes.PathPrefix, []string{"/api", "/api/", "/api/v1"}, []string{"/apis"}},
		{"/api", routes.PathExact, []string{"/api"}, []string{"/api/", "/API", "/apix"}},
		{"/v1/items(1);x=y", routes.PathExact, []string{"/v1/items(1);x=y"}, []string{"/v1/items1;x=y", "/v1/itemsX1);x=y"}},
		{"/a.b", routes.PathPrefix, []string{"/a.b", "/a.b/c"}, []string{"/aXb"}},
		{"/a+b$", routes.PathPrefix, []string{"/a+b$"}, []string{"/aab", "/a+b"}},
		{"/", routes.PathPrefix, []string{"/a\nb", "/\n"}, nil},
		{"/api", routes.PathPrefix, []string{"/api/\n", "/api/a\nb"}, []string{"/api\n"}},
	}
	for _, c := range cases {
		re := regexp.MustCompile(PathPattern(c.path, c.t))
		for _, p := range c.match {
			if !re.MatchString(p) {
				t.Errorf("%s %s does not match %q", c.t, c.path, p)
			}
		}
		for _, p := range c.no {
			if re.MatchString(p) {
				t.Errorf("%s %s matches %q", c.t, c.path, p)
			}
		}
	}
}

func TestHostWithoutCertificateRedirects(t *testing.T) {
	in := fullInput()
	in.CertHosts = map[string]bool{}
	cfg, err := Render(in)
	if err != nil {
		t.Fatal(err)
	}
	checkInvariants(t, cfg, in)
	for _, h := range []string{"shop.example.com", "plain.example.net"} {
		if !bytes.Contains(cfg, []byte(`"https://`+h+`{http.request.uri}"`)) {
			t.Fatalf("%s does not redirect", h)
		}
	}
	// Only the route with sslRedirect false is proxied, and there is no
	// TLS listener.
	if bytes.Contains(cfg, []byte(`"tls"`)) || bytes.Count(cfg, []byte(`"handler":"reverse_proxy"`)) != 1 {
		t.Fatalf("config: %s", cfg)
	}
}

func TestCheckLayoutPath(t *testing.T) {
	for _, p := range []string{"/run/kubehz/caddy-admin.sock", "/a", "/a-b_c.d/e~f@g+h=i,j:k"} {
		if err := CheckLayoutPath(p); err != nil {
			t.Errorf("%q: %v", p, err)
		}
	}
	for _, p := range []string{"", "a", "/a b", "/a\tb", "/a\nb", "/a\x00", "/a\"b", "/a\\b", "/{a}", "/a|b", "/\u00e9", "/a\x7f", "/" + strings.Repeat("a", MaxLayoutPath)} {
		if err := CheckLayoutPath(p); err == nil {
			t.Errorf("%q was accepted", p)
		}
	}
}

func TestMarkers(t *testing.T) {
	d := "0123456789abcdef0123456789abcdef"
	if FullMarker(d) != "g0123456789abcdef0123" || MinimalMarker(d) != "m0123456789abcdef0123" || StageFolderName(d) != "certs-0123456789abcdef" {
		t.Fatal(FullMarker(d), MinimalMarker(d), StageFolderName(d))
	}
	for _, m := range []string{FullMarker(d), MinimalMarker(d)} {
		if !markerRE.MatchString(m) {
			t.Fatalf("marker %q", m)
		}
	}
	for _, bad := range []string{"", "0123", "0123456789ABCDEF0123", "0123456789abcdef012x"} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("the digest %q was accepted", bad)
				}
			}()
			FullMarker(bad)
		}()
	}
}

func TestWorstCaseSize(t *testing.T) {
	in := fullInput()
	n, err := WorstCaseSize(in.Document, DefaultStageDir)
	if err != nil {
		t.Fatal(err)
	}
	// The sidecar's config of the same document with fewer certificates
	// and the default layout is not larger.
	in.Layout = DefaultLayout()
	in.Layout.CertFolder = DefaultStageDir + "/" + StageFolderName("0123456789abcdef0123456789abcdef")
	in.Marker = FullMarker("0123456789abcdef0123456789abcdef")
	cfg, err := Render(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg) > n {
		t.Fatalf("the config has %d bytes, the worst case %d", len(cfg), n)
	}
	// A layout with the longest paths adds less than the margin of the
	// edge budget.
	long := DefaultLayout()
	long.AdminSocket = "/" + strings.Repeat("a", MaxLayoutPath-1)
	long.StorageRoot = "/" + strings.Repeat("b", MaxLayoutPath-1)
	long.CertFolder = "/" + strings.Repeat("c", MaxLayoutPath-1)
	in.Layout = long
	in.CertHosts = map[string]bool{"shop.example.com": true, "api.example.org": true, "plain.example.net": true}
	cfg, err = Render(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg)-n >= MaxRenderedBytes-EdgeBudgetBytes {
		t.Fatalf("a long layout adds %d bytes", len(cfg)-n)
	}
}

func TestPrecedence(t *testing.T) {
	rs := []routes.Route{
		route("a.example.com", "/", routes.PathPrefix, "10.0.0.1", 80),
		route("a.example.com", "/a", routes.PathPrefix, "10.0.0.2", 80),
		route("a.example.com", "/a", routes.PathExact, "10.0.0.3", 80),
		route("a.example.com", "/ab/c", routes.PathPrefix, "10.0.0.4", 80),
		route("a.example.com", "/b", routes.PathPrefix, "10.0.0.5", 80),
		route("a.example.com", "/c/", routes.PathPrefix, "10.0.0.6", 80),
		route("a.example.com", "/c", routes.PathExact, "10.0.0.7", 80),
		route("a.example.com", "/", routes.PathExact, "10.0.0.8", 80),
	}
	sortByPrecedence(rs)
	var got []string
	for _, r := range rs {
		got = append(got, string(r.PathType)+" "+r.Path)
	}
	want := []string{"Prefix /ab/c", "Exact /a", "Exact /c", "Prefix /a", "Prefix /b", "Prefix /c/", "Exact /", "Prefix /"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("order %v, want %v", got, want)
	}
}

func TestChallengeRoute(t *testing.T) {
	cfg, err := Minimal(testThumbprint, "m1", DefaultLayout())
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(tokenPattern)
	for _, p := range []string{"/.well-known/acme-challenge/" + strings.Repeat("a", 16), "/.well-known/acme-challenge/" + strings.Repeat("Z_-9", 32)} {
		if !re.MatchString(p) {
			t.Errorf("the token path %q does not match", p)
		}
	}
	for _, p := range []string{
		"/.well-known/acme-challenge/" + strings.Repeat("a", 15),
		"/.well-known/acme-challenge/" + strings.Repeat("a", 129),
		"/.well-known/acme-challenge/" + strings.Repeat("a", 16) + "/x",
		"/.well-known/acme-challenge/" + strings.Repeat("a", 15) + "{",
		"/.well-known/acme-challenge/" + strings.Repeat("a", 15) + ".",
	} {
		if re.MatchString(p) {
			t.Errorf("the path %q matches the token pattern", p)
		}
	}
	if !bytes.Contains(cfg, []byte(`"body":"{http.regexp.acme.1}.`+testThumbprint+`"`)) {
		t.Fatalf("no challenge answer: %s", cfg)
	}
	noThumb, err := Minimal("", "m1", DefaultLayout())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(noThumb, []byte("http.regexp.acme")) {
		t.Fatal("a challenge answer without a thumbprint")
	}
}

func TestRenderedSizeOfTheBudgets(t *testing.T) {
	// The largest document within the route and host budgets must render
	// to valid JSON; the edge then cuts it to MaxRenderedBytes.
	in := fullInput()
	in.Document.Routes = nil
	in.CertHosts = map[string]bool{}
	long := "/" + strings.Repeat("p", routes.MaxPathLength-5)
	for i := 0; i < routes.MaxRoutes; i++ {
		host := fmt.Sprintf("h%02d.%s.example.com", i%routes.MaxHosts, strings.Repeat("x", 50))
		in.CertHosts[host] = true
		in.Document.Routes = append(in.Document.Routes, route(host, fmt.Sprintf("%s%03d", long, i), routes.PathPrefix, "fd00:1234:5678:9abc:def0:1234:5678:9abc", 65535))
	}
	cfg, err := Render(in)
	if err != nil {
		t.Fatal(err)
	}
	checkInvariants(t, cfg, in)
	t.Logf("the largest config has %d bytes", len(cfg))
}

// FuzzRender checks that a route that passes the checks always renders,
// that the config keeps its invariants, and that the path pattern matches
// the path itself.
func FuzzRender(f *testing.F) {
	f.Add("shop.example.com", "/", true, "10.96.0.10", int32(80), true, true)
	f.Add("a.example.org", "/api/", false, "fd00::1", int32(8080), false, false)
	f.Add("b.example.net", "/x(y)", true, "10.0.0.1", int32(1), true, false)
	f.Fuzz(func(t *testing.T, host, path string, exact bool, ip string, port int32, cert, redirect bool) {
		r := route(host, path, routes.PathPrefix, ip, port)
		if exact {
			r.PathType = routes.PathExact
		}
		r.Options.SSLRedirect = redirect
		in := fullInput()
		in.Document.Routes = append(in.Document.Routes, r)
		if cert {
			in.CertHosts = map[string]bool{host: true}
		}
		cfg, err := Render(in)
		if routes.CheckRoute(r) != nil {
			if err == nil {
				t.Fatalf("rendered the route %+v", r)
			}
			return
		}
		if err != nil {
			t.Fatalf("the route %+v passes the checks but does not render: %v", r, err)
		}
		checkInvariants(t, cfg, in)
		re, err := regexp.Compile(PathPattern(r.Path, r.PathType))
		if err != nil {
			t.Fatal(err)
		}
		if !re.MatchString(r.Path) {
			t.Fatalf("the pattern %s does not match its path %q", re, r.Path)
		}
	})
}

// TestStartCommand: the command keeps the paths out of the script text, and
// each run writes a new key with mode 0644 before it starts Caddy.
func TestStartCommand(t *testing.T) {
	for _, bad := range [][3]string{
		{"caddy", "relative", "/etc/startup.json"},
		{"caddy", "/run/x", "/etc/start up.json"},
		{"", "/run/x", "/etc/startup.json"},
		{"-x", "/run/x", "/etc/startup.json"},
	} {
		if _, err := StartCommand(bad[0], bad[1], bad[2]); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
	cmd, err := StartCommand("caddy", DefaultIncarnation, "/etc/kubehz-caddy/startup.json")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/bin/sh", "-ec", startScript, "caddy-start", DefaultIncarnation, "/etc/kubehz-caddy/startup.json", "caddy"}
	if !reflect.DeepEqual(cmd, want) || strings.Contains(startScript, "/run/") {
		t.Fatalf("command %q", cmd)
	}
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh")
	}
	if _, err := os.Stat("/proc/sys/kernel/random/uuid"); err != nil {
		t.Skip("no kernel UUID source")
	}
	dir := t.TempDir()
	// The fake Caddy writes the key that it sees and its arguments.
	fake := filepath.Join(dir, "fake-caddy")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\necho \"$(cat \"$INC\" 2>/dev/null) $*\" > \"$OUT\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	inc := filepath.Join(dir, "caddy-incarnation")
	out := filepath.Join(dir, "out")
	keyRE := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\n$`)
	start := func(inc string) error {
		t.Helper()
		_ = os.Remove(out)
		cmd, err := StartCommand(fake, inc, "/etc/startup.json")
		if err != nil {
			t.Fatal(err)
		}
		c := exec.Command(cmd[0], cmd[1:]...)
		c.Env = []string{"PATH=/usr/bin:/bin", "INC=" + inc, "OUT=" + out}
		if b, err := c.CombinedOutput(); err != nil {
			return fmt.Errorf("%w: %s", err, b)
		}
		return nil
	}
	run := func() string {
		t.Helper()
		if err := start(inc); err != nil {
			t.Fatal(err)
		}
		key, err := os.ReadFile(inc)
		if err != nil || !keyRE.Match(key) {
			t.Fatalf("key %q: %v", key, err)
		}
		got, err := os.ReadFile(out)
		if want := strings.TrimSuffix(string(key), "\n") + " run --config /etc/startup.json\n"; err != nil || string(got) != want {
			t.Fatalf("caddy got %q, want %q: %v", got, want, err)
		}
		info, err := os.Stat(inc)
		if err != nil || info.Mode().Perm() != 0o644 {
			t.Fatalf("key file %v: %v", info.Mode(), err)
		}
		if _, err := os.Stat(inc + ".new"); !os.IsNotExist(err) {
			t.Fatalf("the temporary file stays: %v", err)
		}
		return string(key)
	}
	if first, second := run(), run(); first == second {
		t.Fatal("two starts got the same key")
	}
	// A key that cannot be written ends the script before Caddy starts.
	if err := start(filepath.Join(dir, "missing", "caddy-incarnation")); err == nil {
		t.Fatal("the start went on without a key")
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("caddy started without a key: %v", err)
	}
}
