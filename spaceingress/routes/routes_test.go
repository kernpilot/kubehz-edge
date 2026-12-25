package routes

import (
	"bytes"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

const testSpace = "shop"

// testRanges are the Service address ranges of the tests.
var testRanges = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("fd00::/8")}

func route(host, path string, t PathType, ip string, port int32) Route {
	return Route{Host: host, Path: path, PathType: t, Backend: Backend{ClusterIP: ip, Port: port}, Options: DefaultOptions()}
}

func doc(rs ...Route) Document {
	return Document{APIVersion: APIVersion, Space: testSpace, Generation: 7, Routes: rs}
}

func mustMarshal(t testing.TB, d Document) []byte {
	t.Helper()
	b, err := Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseRoundTrip(t *testing.T) {
	d := doc(
		route("shop.example.com", "/", PathPrefix, "10.96.0.10", 80),
		route("shop.example.com", "/api", PathExact, "10.96.0.11", 8080),
		route("api.example.org", "/v1/", PathPrefix, "fd00::10", 443),
	)
	d.Routes[1].Options = Options{IdleTimeoutSeconds: 1, ResponseHeaderTimeoutSeconds: 600, MaxBodyBytes: MinBodyBytes, SSLRedirect: false, BackendProtocol: ProtocolH2C}
	p, err := Parse(mustMarshal(t, d), testSpace, testRanges)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Dropped) != 0 {
		t.Fatalf("dropped: %+v", p.Dropped)
	}
	if !reflect.DeepEqual(p.Document, d) {
		t.Fatalf("got %+v\nwant %+v", p.Document, d)
	}
	if got, want := p.Hosts(), []string{"api.example.org", "shop.example.com"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("hosts %v, want %v", got, want)
	}
}

func TestMarshalEmptyRoutes(t *testing.T) {
	b := mustMarshal(t, Document{APIVersion: APIVersion, Space: testSpace, Generation: 1})
	if !bytes.Contains(b, []byte(`"routes":[]`)) {
		t.Fatalf("no empty list: %s", b)
	}
	p, err := Parse(b, testSpace, testRanges)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Document.Routes) != 0 || p.Document.Routes == nil {
		t.Fatalf("routes %#v", p.Document.Routes)
	}
}

// valid is a document as JSON text, so that a test can change one byte
// sequence of it.
const valid = `{"apiVersion":"kubehz.cloud/routes/v1","space":"shop","generation":3,"routes":[` +
	`{"host":"shop.example.com","path":"/","pathType":"Prefix","backend":{"clusterIP":"10.96.0.10","port":80},` +
	`"options":{"idleTimeoutSeconds":60,"responseHeaderTimeoutSeconds":60,"maxBodyBytes":67108864,"sslRedirect":true,"backendProtocol":"HTTP"}}]}`

func TestParseValidText(t *testing.T) {
	p, err := Parse([]byte(valid), testSpace, testRanges)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Document.Routes) != 1 || len(p.Dropped) != 0 {
		t.Fatalf("routes %d dropped %v", len(p.Document.Routes), p.Dropped)
	}
}

func TestParseRefusesTheDocument(t *testing.T) {
	cases := map[string]string{
		"not JSON":                `{`,
		"an array":                `[]`,
		"null":                    `null`,
		"other version":           strings.Replace(valid, "routes/v1", "routes/v2", 1),
		"other Space":             strings.Replace(valid, `"space":"shop"`, `"space":"bank"`, 1),
		"generation zero":         strings.Replace(valid, `"generation":3`, `"generation":0`, 1),
		"generation negative":     strings.Replace(valid, `"generation":3`, `"generation":-1`, 1),
		"generation float":        strings.Replace(valid, `"generation":3`, `"generation":3.5`, 1),
		"routes null":             `{"apiVersion":"kubehz.cloud/routes/v1","space":"shop","generation":3,"routes":null}`,
		"routes an object":        `{"apiVersion":"kubehz.cloud/routes/v1","space":"shop","generation":3,"routes":{}}`,
		"routes missing":          `{"apiVersion":"kubehz.cloud/routes/v1","space":"shop","generation":3}`,
		"unknown field":           strings.Replace(valid, `"generation":3`, `"generation":3,"handler":"file_server"`, 1),
		"field in other case":     strings.Replace(valid, `"space":"shop"`, `"Space":"shop"`, 1),
		"field twice":             strings.Replace(valid, `"space":"shop"`, `"space":"shop","space":"shop"`, 1),
		"space twice, last other": strings.Replace(valid, `"space":"shop"`, `"space":"shop","space":"bank"`, 1),
		"data after":              valid + `{}`,
		"text after":              valid + ` x`,
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(in), testSpace, testRanges); err == nil {
				t.Fatalf("accepted %s", in)
			}
		})
	}
	t.Run("too large", func(t *testing.T) {
		big := strings.Replace(valid, `"space":"shop"`, `"space":"shop"`+strings.Repeat(" ", MaxDocumentBytes), 1)
		if _, err := Parse([]byte(big), testSpace, testRanges); err == nil || !strings.Contains(err.Error(), "bytes") {
			t.Fatalf("err %v", err)
		}
	})
	t.Run("bad sidecar Space", func(t *testing.T) {
		if _, err := Parse([]byte(valid), "Shop", testRanges); err == nil {
			t.Fatal("accepted the Space name Shop")
		}
	})
}

func TestParseDropsARouteAlone(t *testing.T) {
	good := `{"host":"a.example.com","path":"/","pathType":"Prefix","backend":{"clusterIP":"10.96.0.10","port":80},` +
		`"options":{"idleTimeoutSeconds":60,"responseHeaderTimeoutSeconds":60,"maxBodyBytes":67108864,"sslRedirect":true,"backendProtocol":"HTTP"}}`
	bad := map[string]string{
		"handler field":      strings.Replace(good, `"path":"/"`, `"path":"/","handler":"file_server"`, 1),
		"root field":         strings.Replace(good, `"path":"/"`, `"path":"/","root":"/run/kubehz/certs"`, 1),
		"upstream field":     strings.Replace(good, `"port":80`, `"port":80,"dial":"169.254.169.254:80"`, 1),
		"options field":      strings.Replace(good, `"backendProtocol":"HTTP"`, `"backendProtocol":"HTTP","body":"x"`, 1),
		"host in other case": strings.Replace(good, `"host"`, `"Host"`, 1),
		"host null":          strings.Replace(good, `"a.example.com"`, `null`, 1),
		"options missing":    strings.Replace(good, `,"options":{"idleTimeoutSeconds":60,"responseHeaderTimeoutSeconds":60,"maxBodyBytes":67108864,"sslRedirect":true,"backendProtocol":"HTTP"}`, ``, 1),
		"preview host":       strings.Replace(good, `a.example.com`, `shop-k7m4.kubehz.page`, 1),
		"namespace host":     strings.Replace(good, `a.example.com`, `shop.k7m4.kubehz.page`, 1),
		"platform host":      strings.Replace(good, `a.example.com`, `app.kubehz.cloud`, 1),
		"wildcard host":      strings.Replace(good, `a.example.com`, `*.example.com`, 1),
		"upper-case host":    strings.Replace(good, `a.example.com`, `A.example.com`, 1),
		"challenge path":     strings.Replace(good, `"path":"/"`, `"path":"/.well-known/acme-challenge/x"`, 1),
		"regex path type":    strings.Replace(good, `"Prefix"`, `"ImplementationSpecific"`, 1),
		"loopback backend":   strings.Replace(good, `10.96.0.10`, `127.0.0.1`, 1),
		"link-local backend": strings.Replace(good, `10.96.0.10`, `169.254.169.254`, 1),
		"port zero":          strings.Replace(good, `"port":80`, `"port":0`, 1),
		"port too large":     strings.Replace(good, `"port":80`, `"port":65536`, 1),
		"port as string":     strings.Replace(good, `"port":80`, `"port":"80"`, 1),
		"timeout zero":       strings.Replace(good, `"idleTimeoutSeconds":60`, `"idleTimeoutSeconds":0`, 1),
		"timeout too long":   strings.Replace(good, `"responseHeaderTimeoutSeconds":60`, `"responseHeaderTimeoutSeconds":601`, 1),
		"body too small":     strings.Replace(good, `"maxBodyBytes":67108864`, `"maxBodyBytes":1023`, 1),
		"body too large":     strings.Replace(good, `"maxBodyBytes":67108864`, `"maxBodyBytes":2147483649`, 1),
		"protocol h2":        strings.Replace(good, `"backendProtocol":"HTTP"`, `"backendProtocol":"H2"`, 1),
		"redirect as string": strings.Replace(good, `"sslRedirect":true`, `"sslRedirect":"true"`, 1),
		"a string":           `"a.example.com"`,
	}
	for name, r := range bad {
		t.Run(name, func(t *testing.T) {
			in := `{"apiVersion":"kubehz.cloud/routes/v1","space":"shop","generation":3,"routes":[` +
				strings.Replace(good, "a.example.com", "b.example.com", 1) + `,` + r + `]}`
			p, err := Parse([]byte(in), testSpace, testRanges)
			if err != nil {
				t.Fatalf("the document was refused: %v", err)
			}
			if len(p.Document.Routes) != 1 || p.Document.Routes[0].Host != "b.example.com" {
				t.Fatalf("routes %+v", p.Document.Routes)
			}
			if len(p.Dropped) != 1 || p.Dropped[0].Index != 1 || p.Dropped[0].Reason == "" {
				t.Fatalf("dropped %+v", p.Dropped)
			}
		})
	}
}

func TestParseServiceRanges(t *testing.T) {
	d := doc(
		route("a.example.com", "/in", PathPrefix, "10.96.0.10", 80),
		route("a.example.com", "/out", PathPrefix, "192.0.2.10", 80),
		route("a.example.com", "/v6", PathPrefix, "fd00::10", 80),
		route("a.example.com", "/v6out", PathPrefix, "2001:db8::10", 80),
	)
	p, err := Parse(mustMarshal(t, d), testSpace, testRanges)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Document.Routes) != 2 || p.Document.Routes[0].Path != "/in" || p.Document.Routes[1].Path != "/v6" {
		t.Fatalf("routes %+v", p.Document.Routes)
	}
	if len(p.Dropped) != 2 || p.Dropped[0].Index != 1 || p.Dropped[1].Index != 3 || !strings.Contains(p.Dropped[0].Reason, "Service address range") {
		t.Fatalf("dropped %+v", p.Dropped)
	}
	// A route outside the ranges does not take the key of a later route.
	d2 := doc(route("a.example.com", "/x", PathPrefix, "192.0.2.10", 80), route("a.example.com", "/x", PathPrefix, "10.96.0.11", 80))
	p, err = Parse(mustMarshal(t, d2), testSpace, testRanges)
	if err != nil || len(p.Document.Routes) != 1 || p.Document.Routes[0].Backend.ClusterIP != "10.96.0.11" {
		t.Fatalf("parsed %+v, %v", p, err)
	}
	for _, bad := range [][]netip.Prefix{nil, {}, {netip.MustParsePrefix("10.96.0.1/12")}, {{}}} {
		if _, err := Parse(mustMarshal(t, d), testSpace, bad); err == nil {
			t.Errorf("the ranges %v were accepted", bad)
		}
	}
	// A dual-stack shard, and the sidecar has only the IPv4 range: the
	// IPv6 backend is dropped, and the reason names its address. So the
	// deploy must give every Service range of the shard.
	p, err = Parse(mustMarshal(t, d), testSpace, []netip.Prefix{netip.MustParsePrefix("10.96.0.0/12")})
	if err != nil || len(p.Document.Routes) != 1 || len(p.Dropped) != 3 || p.Dropped[1].Index != 2 ||
		!strings.Contains(p.Dropped[1].Reason, "fd00::10") {
		t.Fatalf("parsed %+v, %v", p, err)
	}
}

func TestConflictKey(t *testing.T) {
	r := func(host, path string, pt PathType) Route { return route(host, path, pt, "10.96.0.10", 80) }
	same := [][2]Route{
		{r("a.example.com", "/api", PathPrefix), r("a.example.com", "/api/", PathPrefix)},
		{r("a.example.com", "/", PathPrefix), r("a.example.com", "/", PathPrefix)},
	}
	differ := [][2]Route{
		{r("a.example.com", "/api", PathExact), r("a.example.com", "/api/", PathExact)},
		{r("a.example.com", "/api", PathExact), r("a.example.com", "/api", PathPrefix)},
		{r("a.example.com", "/", PathPrefix), r("b.example.com", "/", PathPrefix)},
		{r("a.example.com", "/", PathPrefix), r("a.example.com", "/a", PathPrefix)},
	}
	for _, c := range same {
		if ConflictKey(c[0]) != ConflictKey(c[1]) {
			t.Errorf("%q and %q differ", ConflictKey(c[0]), ConflictKey(c[1]))
		}
	}
	for _, c := range differ {
		if ConflictKey(c[0]) == ConflictKey(c[1]) {
			t.Errorf("%+v and %+v have the key %q", c[0], c[1], ConflictKey(c[0]))
		}
	}
	// Parse keeps the first of two Prefix routes that differ only in the
	// trailing slash.
	p, err := Parse(mustMarshal(t, doc(same[0][0], same[0][1])), testSpace, testRanges)
	if err != nil || len(p.Document.Routes) != 1 || p.Document.Routes[0].Path != "/api" || len(p.Dropped) != 1 || p.Dropped[0].Index != 1 {
		t.Fatalf("parsed %+v, %v", p, err)
	}
}

func TestParseDuplicatesAndBudgets(t *testing.T) {
	t.Run("duplicate", func(t *testing.T) {
		d := doc(
			route("a.example.com", "/x", PathPrefix, "10.96.0.10", 80),
			route("a.example.com", "/x", PathPrefix, "10.96.0.11", 80),
			route("a.example.com", "/x", PathExact, "10.96.0.12", 80),
		)
		p, err := Parse(mustMarshal(t, d), testSpace, testRanges)
		if err != nil {
			t.Fatal(err)
		}
		if len(p.Document.Routes) != 2 || p.Document.Routes[0].Backend.ClusterIP != "10.96.0.10" {
			t.Fatalf("routes %+v", p.Document.Routes)
		}
		if len(p.Dropped) != 1 || p.Dropped[0].Index != 1 {
			t.Fatalf("dropped %+v", p.Dropped)
		}
	})
	t.Run("routes", func(t *testing.T) {
		var rs []Route
		for i := 0; i < MaxRoutes+3; i++ {
			rs = append(rs, route("a.example.com", fmt.Sprintf("/p%d", i), PathPrefix, "10.96.0.10", 80))
		}
		p, err := Parse(mustMarshal(t, doc(rs...)), testSpace, testRanges)
		if err != nil {
			t.Fatal(err)
		}
		if len(p.Document.Routes) != MaxRoutes || len(p.Dropped) != 3 || p.Dropped[0].Index != MaxRoutes {
			t.Fatalf("routes %d dropped %+v", len(p.Document.Routes), p.Dropped)
		}
	})
	t.Run("hosts", func(t *testing.T) {
		var rs []Route
		for i := 0; i < MaxHosts+2; i++ {
			rs = append(rs, route(fmt.Sprintf("h%d.example.com", i), "/", PathPrefix, "10.96.0.10", 80))
		}
		// A route of a host that is in already still fits.
		rs = append(rs, route("h0.example.com", "/more", PathPrefix, "10.96.0.10", 80))
		p, err := Parse(mustMarshal(t, doc(rs...)), testSpace, testRanges)
		if err != nil {
			t.Fatal(err)
		}
		if len(p.Hosts()) != MaxHosts || len(p.Document.Routes) != MaxHosts+1 || len(p.Dropped) != 2 {
			t.Fatalf("hosts %d routes %d dropped %+v", len(p.Hosts()), len(p.Document.Routes), p.Dropped)
		}
	})
}

func TestReservedNameExports(t *testing.T) {
	tlds := ReservedTLDs()
	if strings.Join(tlds, ",") != "alt,arpa,example,internal,invalid,local,localhost,onion,test" {
		t.Fatalf("reserved TLDs %v", tlds)
	}
	zones := PlatformZones()
	if strings.Join(zones, ",") != "kubehz.cloud,kubehz.dev,kubehz.in.net,kubehz.app,kubehz.io,kubehz.page,lok8s.dev" {
		t.Fatalf("platform zones %v", zones)
	}
	for _, tld := range tlds {
		if CheckHost("a.b."+tld) == nil {
			t.Errorf("a.b.%s passes", tld)
		}
	}
	for _, z := range zones {
		if CheckHost(z) == nil || CheckHost("a."+z) == nil {
			t.Errorf("%s passes", z)
		}
	}
	// The copies do not change the lists.
	tlds[0], zones[0] = "com", "example.com"
	if ReservedTLDs()[0] != "alt" || PlatformZones()[0] != "kubehz.cloud" || CheckHost("shop.example.com") != nil {
		t.Fatal("a copy changed a list")
	}
}

func TestCheckHost(t *testing.T) {
	ok := []string{"example.com", "a.b.example.co.uk", "xn--bcher-kva.ch", "a-b.example.com", "1.example.com", "x.y"}
	bad := []string{
		"", "example", "Example.com", "*.example.com", "a..example.com", ".example.com", "example.com.",
		"-a.example.com", "a-.example.com", "a_b.example.com", "bücher.ch", "10.0.0.1", "1.2", "[::1]",
		"localhost", "a.localhost", "printer.local", "db.internal", "1.0.0.10.in-addr.arpa",
		"a.test", "x.invalid", "shop.example", "abc.onion", "x.alt",
		"kubehz.cloud", "app.kubehz.cloud", "x.kubehz.dev", "kkp.kubehz.in.net", "kubehz.app", "a.kubehz.io", "lok8s.dev", "x.lok8s.dev",
		strings.Repeat("a", 64) + ".example.com",
		strings.Repeat("a.", 126) + "com",
		"a.example.com:443", "a.example.com/x", "a example.com",
	}
	for _, h := range ok {
		if err := CheckHost(h); err != nil {
			t.Errorf("%q: %v", h, err)
		}
	}
	for _, h := range bad {
		if err := CheckHost(h); err == nil {
			t.Errorf("%q accepted", h)
		}
	}
	// Names that only end like a platform zone are tenant names.
	for _, h := range []string{"mykubehz.cloud", "notlok8s.dev", "notkubehz.page", "kubehz.page.example.org"} {
		if err := CheckHost(h); err != nil {
			t.Errorf("%q: %v", h, err)
		}
	}
}

func TestCheckPath(t *testing.T) {
	ok := map[string]PathType{
		"/": PathPrefix, "/a": PathExact, "/a/": PathPrefix, "/a-b_c.d~e": PathPrefix, "/v1/items(1);x=y": PathExact,
		"/@user:1": PathPrefix, "/.well-known/security.txt": PathExact, "/.well-known/acme-challengex": PathPrefix,
		"/" + strings.Repeat("a", MaxPathLength-1): PathPrefix,
	}
	bad := []struct {
		path string
		t    PathType
	}{
		{"/a", "ImplementationSpecific"}, {"/a", ""}, {"/a", "prefix"},
	}
	for _, p := range []string{
		"", "a", "/a*", "/a%2F", "/a b", "/a?b", "/a#b", "/{x}", "/a\\b", "/\x00", "/ü", "//a", "/a//b", "/./a",
		"/a/../b", "/a/.", "/a/..", "/.well-known/acme-challenge", "/.well-known/acme-challenge/",
		"/.well-known/acme-challenge/tok", "/" + strings.Repeat("a", MaxPathLength),
	} {
		bad = append(bad, struct {
			path string
			t    PathType
		}{p, PathPrefix}, struct {
			path string
			t    PathType
		}{p, PathExact})
	}
	for p, ty := range ok {
		if err := CheckPath(p, ty); err != nil {
			t.Errorf("%q %s: %v", p, ty, err)
		}
	}
	for _, b := range bad {
		if err := CheckPath(b.path, b.t); err == nil {
			t.Errorf("%q %s accepted", b.path, b.t)
		}
	}
}

func TestCheckBackend(t *testing.T) {
	ok := []Backend{{"10.96.0.10", 80}, {"10.43.255.254", 65535}, {"fd00::a", 1}, {"192.168.1.5", 8080}}
	bad := []Backend{
		{"", 80}, {"10.96.0.010", 80}, {"010.96.0.10", 80}, {"fd00::A", 80}, {"fd00:0::a", 80}, {"::ffff:10.0.0.1", 80},
		{"fe80::1%eth0", 80}, {"0.0.0.0", 80}, {"::", 80}, {"127.0.0.1", 80}, {"::1", 80}, {"169.254.169.254", 80},
		{"fe80::1", 80}, {"224.0.0.1", 80}, {"ff02::1", 80}, {"service.ns", 80}, {"10.96.0.10:80", 80},
		{"10.96.0.10", 0}, {"10.96.0.10", -1}, {"10.96.0.10", 65536},
	}
	for _, b := range ok {
		if err := CheckBackend(b); err != nil {
			t.Errorf("%+v: %v", b, err)
		}
	}
	for _, b := range bad {
		if err := CheckBackend(b); err == nil {
			t.Errorf("%+v accepted", b)
		}
	}
}

func TestCheckSpace(t *testing.T) {
	for _, s := range []string{"a", "shop", "a-1", strings.Repeat("a", 63)} {
		if err := CheckSpace(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	for _, s := range []string{"", "-a", "a-", "A", "a.b", "a_b", strings.Repeat("a", 64)} {
		if err := CheckSpace(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

// FuzzParse checks that Parse never panics, and that every document it
// accepts holds only routes that pass the checks, within the budgets, and
// that Marshal writes it again without a change.
func FuzzParse(f *testing.F) {
	f.Add([]byte(valid))
	f.Add([]byte(`{"apiVersion":"kubehz.cloud/routes/v1","space":"shop","generation":1,"routes":[]}`))
	f.Add([]byte(strings.Replace(valid, `"path":"/"`, `"path":"/a","handler":"file_server"`, 1)))
	f.Add([]byte(strings.Replace(valid, `"Prefix"`, `"Exact"`, 1)))
	f.Add([]byte(`{"apiVersion":"kubehz.cloud/routes/v1","space":"shop","generation":1,"routes":[{}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := Parse(data, testSpace, testRanges)
		if err != nil {
			return
		}
		d := p.Document
		if d.APIVersion != APIVersion || d.Space != testSpace || d.Generation < 1 || d.Routes == nil {
			t.Fatalf("accepted the document %+v", d)
		}
		if len(d.Routes) > MaxRoutes || len(d.Hosts()) > MaxHosts {
			t.Fatalf("over a budget: %d routes, %d hosts", len(d.Routes), len(d.Hosts()))
		}
		for _, r := range d.Routes {
			if err := CheckRoute(r); err != nil {
				t.Fatalf("accepted the route %+v: %v", r, err)
			}
		}
		again, err := Parse(mustMarshal(t, d), testSpace, testRanges)
		if err != nil {
			t.Fatalf("the written document is refused: %v", err)
		}
		if len(again.Dropped) != 0 || !reflect.DeepEqual(again.Document, d) {
			t.Fatalf("the round trip changed the document: %+v", again)
		}
	})
}

func TestPreviewNames(t *testing.T) {
	for _, h := range []string{"a.preview.invalid", "a.x.y.preview.invalid", "a..preview.invalid", "*.shop.preview.invalid", "a.-n.preview.invalid", "UPPER.shop.preview.invalid", strings.Repeat("x", 64) + ".shop.preview.invalid", "a.shop.preview.invalid.", "shop.kubehz.page"} {
		if _, ok := PreviewNamespace(h); ok {
			t.Errorf("%q accepted", h)
		}
	}
	h := "a.shop.preview.invalid"
	if CheckHost(h) == nil {
		t.Fatal("custom domain accepted preview")
	}
	r := Route{Host: h, Path: "/", PathType: PathPrefix, Backend: Backend{ClusterIP: "10.96.0.4", Port: 80}, Options: DefaultOptions()}
	r.Options.SSLRedirect = false
	if CheckRoute(r) == nil {
		t.Fatal("cleartext preview accepted")
	}
}
