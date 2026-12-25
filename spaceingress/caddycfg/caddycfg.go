// Package caddycfg turns a route document (package routes) into the JSON
// config of the Space's Caddy proxy. It is the fixed template of the render
// sidecar: the config has three handler kinds only (reverse_proxy to a
// backend of the document, the challenge responder and a static 404), and
// a request_body limit and header changes in front of reverse_proxy. It has
// no text template, no snippet, no file server and no other upstream.
//
// Fixed behaviour of every config:
//   - The admin API listens only on a unix socket with the mode
//     AdminSocketMode, and Caddy does not save the config.
//   - Automatic HTTPS is off, and the config has no issuer: Caddy never
//     contacts a CA. OCSP stapling is off.
//   - The HTTP listener answers the challenge path first, for any Host:
//     <token>.<thumbprint> when the token matches its pattern and a
//     thumbprint is set, else 404.
//   - A host gets an HTTPS route only when its certificate is in the
//     certificate folder (Input.CertHosts). The TLS listener accepts only
//     the server names of those hosts: a handshake for any other name, or
//     with no name, finds no TLS config and fails. There is no default or
//     self-signed certificate. With no certificate at all, the config has no
//     TLS listener.
//   - On HTTP, a route with sslRedirect true (the default) redirects to
//     HTTPS, also when its host has no usable certificate. So a missing,
//     unusable or expired certificate never turns on plain HTTP. Only a
//     route with sslRedirect false, the tenant's choice, serves on HTTP.
//   - Paths match case-sensitive, as literal text (path_regexp with quoted
//     patterns), on the path that Caddy cleaned.
//   - The proxy deletes every forwarding header of the client (Forwarded,
//     X-Forwarded-* and X-Real-Ip: ClientForwardingHeaders). Then it sets
//     X-Forwarded-For and X-Real-IP to the TCP peer and X-Forwarded-Proto
//     to the scheme of the listener, and Caddy adds X-Forwarded-Host with
//     the Host of the request.
//   - An unknown host gets 404. HTTP/3 is off.
//
// The package uses only the standard library and package routes: it runs on
// the tenant's nodes.
package caddycfg

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/kernpilot/kubehz-edge/spaceingress/routes"
)

// Defaults of the pod layout. The operator mounts the volumes at these
// paths; tests set their own. The render sidecar writes the certificates of
// each config into a new subfolder of DefaultStageDir (StageFolderName).
const (
	DefaultAdminSocket = "/run/kubehz/caddy-admin.sock"
	DefaultStageDir    = "/run/kubehz/certs-active"
	DefaultStorageRoot = "/run/kubehz/caddy-data"
	DefaultHTTPPort    = 8080
	DefaultHTTPSPort   = 8443
	// DefaultIncarnation is the file in which the start command of the
	// Caddy container (StartCommand) writes a new random key before Caddy
	// starts. The render sidecar reads it as the key of the process.
	DefaultIncarnation = "/run/kubehz/caddy-incarnation"
	// MaxLayoutPath is the longest path of a layout. It bounds how much a
	// layout can add to a config that the edge sized with DefaultLayout.
	MaxLayoutPath = 1024
)

// MaxRenderedBytes is the largest config that the render sidecar loads.
// EdgeBudgetBytes is the budget of the edge: it leaves out the routes past
// it (in creation order), with an event. The margin is for a layout with
// longer paths than DefaultLayout (three paths of at most MaxLayoutPath).
const (
	MaxRenderedBytes = 256 << 10
	EdgeBudgetBytes  = MaxRenderedBytes - 8<<10
)

// The IDs of the two servers. A server's "@id" also carries the marker
// (Input.Marker), so the sidecar can see whether Caddy runs its config.
const (
	HTTPServer  = "http"
	HTTPSServer = "https"
)

// tokenPattern is the HTTP-01 token. It is the same set as in the design:
// 16 to 128 characters of the base64url alphabet.
const tokenPattern = `^/\.well-known/acme-challenge/([A-Za-z0-9_-]{16,128})$`

// thumbprintRE is a base64url SHA-256 thumbprint without padding (RFC 7638).
var thumbprintRE = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// ValidThumbprint reports whether t is a base64url SHA-256 thumbprint.
func ValidThumbprint(t string) bool { return thumbprintRE.MatchString(t) }

// markerRE is the marker of a config.
var markerRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// digestRE is the digest of the inputs that names a config and its stage
// folder: lowercase hex, at least 20 characters.
var digestRE = regexp.MustCompile(`^[0-9a-f]{20,}$`)

// FullMarker and MinimalMarker are the markers of the render sidecar for
// the inputs with digest (lowercase hex, at least 20 characters).
func FullMarker(digest string) string    { return "g" + digestPrefix(digest, 20) }
func MinimalMarker(digest string) string { return "m" + digestPrefix(digest, 20) }

// StageFolderName is the name of the certificate folder of the config for
// the inputs with digest.
func StageFolderName(digest string) string { return "certs-" + digestPrefix(digest, 16) }

func digestPrefix(digest string, n int) string {
	if !digestRE.MatchString(digest) {
		panic(fmt.Sprintf("caddycfg: the digest %q is not lowercase hex of at least 20 characters", digest))
	}
	return digest[:n]
}

// Layout is where the pod has its socket and folders, and its ports.
type Layout struct {
	AdminSocket string
	CertFolder  string
	StorageRoot string
	HTTPPort    int
	HTTPSPort   int
}

// DefaultLayout returns the layout of the proxy pod.
func DefaultLayout() Layout {
	return Layout{
		AdminSocket: DefaultAdminSocket,
		CertFolder:  DefaultStageDir,
		StorageRoot: DefaultStorageRoot,
		HTTPPort:    DefaultHTTPPort,
		HTTPSPort:   DefaultHTTPSPort,
	}
}

// Check checks the layout: absolute paths of at most MaxLayoutPath bytes
// without braces or '|', and two different ports.
func (l Layout) Check() error {
	for _, p := range []string{l.AdminSocket, l.CertFolder, l.StorageRoot} {
		if err := CheckLayoutPath(p); err != nil {
			return err
		}
	}
	if l.HTTPPort < 1 || l.HTTPPort > 65535 || l.HTTPSPort < 1 || l.HTTPSPort > 65535 || l.HTTPPort == l.HTTPSPort {
		return fmt.Errorf("the ports %d and %d are not two different ports", l.HTTPPort, l.HTTPSPort)
	}
	return nil
}

// CheckLayoutPath checks one path of the layout: an absolute path of at most
// MaxLayoutPath bytes, with only printable ASCII and no space, '"', '\',
// '{', '}' or '|'. So the path has the same length in the JSON config, and
// it cannot hold a Caddy placeholder.
func CheckLayoutPath(p string) error {
	if p == "" || p[0] != '/' || len(p) > MaxLayoutPath {
		return fmt.Errorf("the path %q is not an absolute path of at most %d bytes", p, MaxLayoutPath)
	}
	for i := 0; i < len(p); i++ {
		if c := p[i]; c <= ' ' || c > '~' || strings.IndexByte(`"\{}|`, c) >= 0 {
			return fmt.Errorf("the path %q has the byte %q: a layout path has only printable ASCII, without a space, a quote, a backslash, a brace or '|'", p, c)
		}
	}
	return nil
}

// Input is everything a full config needs.
type Input struct {
	// Document has the routes. Render checks each route again, and refuses
	// the input when one fails: the sidecar passes only parsed documents.
	Document routes.Document
	// Thumbprint is the account thumbprint of the Space. Empty: the
	// challenge path gets 404.
	Thumbprint string
	// CertHosts are the hosts whose certificate is in the certificate
	// folder. Only these hosts get HTTPS. The HTTP routes do not depend on
	// them: a route with sslRedirect redirects also when its host has no
	// certificate, so the loss of a certificate never turns on plain HTTP.
	CertHosts map[string]bool
	// Marker names this config. The sidecar asks Caddy for it to learn
	// whether Caddy still runs this config.
	Marker string
	Layout Layout
}

// Render returns the full config for in.
func Render(in Input) ([]byte, error) {
	if err := in.Layout.Check(); err != nil {
		return nil, err
	}
	if err := checkThumbprint(in.Thumbprint); err != nil {
		return nil, err
	}
	if !markerRE.MatchString(in.Marker) {
		return nil, fmt.Errorf("the marker %q is not a DNS label", in.Marker)
	}
	byHost := map[string][]routes.Route{}
	for i, r := range in.Document.Routes {
		if err := routes.CheckRoute(r); err != nil {
			return nil, fmt.Errorf("route %d: %w", i, err)
		}
		byHost[r.Host] = append(byHost[r.Host], r)
	}
	hosts := make([]string, 0, len(byHost))
	for h := range byHost {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)

	var httpRoutes, httpsRoutes []any
	httpRoutes = append(httpRoutes, challengeRoutes(in.Thumbprint)...)
	var tlsHosts []string
	for _, h := range hosts {
		rs := byHost[h]
		sortByPrecedence(rs)
		httpRoutes = append(httpRoutes, hostRoute(h, rs, "http"))
		if in.CertHosts[h] {
			tlsHosts = append(tlsHosts, h)
			httpsRoutes = append(httpsRoutes, hostRoute(h, rs, "https"))
		}
	}
	httpRoutes = append(httpRoutes, notFound())

	servers := map[string]any{
		HTTPServer: server(in.Marker, HTTPServer, in.Layout.HTTPPort, []string{"h1"}, httpRoutes, nil),
	}
	apps := map[string]any{}
	if len(tlsHosts) > 0 {
		httpsRoutes = append(httpsRoutes, notFound())
		policies := []any{map[string]any{"match": map[string]any{"sni": tlsHosts}}}
		srv := server(in.Marker, HTTPSServer, in.Layout.HTTPSPort, []string{"h1", "h2"}, httpsRoutes, policies)
		srv["strict_sni_host"] = true
		servers[HTTPSServer] = srv
		apps["tls"] = map[string]any{
			"certificates":          map[string]any{"load_folders": []string{in.Layout.CertFolder}},
			"disable_ocsp_stapling": true,
		}
	}
	apps["http"] = map[string]any{"servers": servers}
	return encode(top(in.Layout, apps))
}

// Minimal returns the config with no route: the challenge responder (when
// thumbprint is set) and 404 on HTTP, and no TLS listener. The sidecar
// loads it when a document or a full config is refused.
func Minimal(thumbprint, marker string, l Layout) ([]byte, error) {
	if err := l.Check(); err != nil {
		return nil, err
	}
	if err := checkThumbprint(thumbprint); err != nil {
		return nil, err
	}
	if !markerRE.MatchString(marker) {
		return nil, fmt.Errorf("the marker %q is not a DNS label", marker)
	}
	rs := append(challengeRoutes(thumbprint), notFound())
	apps := map[string]any{"http": map[string]any{"servers": map[string]any{
		HTTPServer: server(marker, HTTPServer, l.HTTPPort, []string{"h1"}, rs, nil),
	}}}
	return encode(top(l, apps))
}

// StartupMarker is the marker of the startup config.
const StartupMarker = "startup"

// startScript is the start command of the Caddy container. $1 is the
// incarnation file, $2 the startup config and $3 the Caddy binary. Each
// container start writes a new random key (a version 4 UUID of the kernel)
// with one rename, and only then starts Caddy. The kubelet starts a
// container again only after the old one exited, so a key names one Caddy
// process, and that process starts after its key is in the file. The file
// mode is 0644: the sidecar reads it under another UID. The key is not a
// secret. A failed command exits the container before Caddy starts.
const startScript = `umask 022
rm -f "$1.new"
cat /proc/sys/kernel/random/uuid > "$1.new"
mv -f "$1.new" "$1"
exec "$3" run --config "$2"
`

// StartCommand returns the command of the Caddy container: /bin/sh runs
// startScript with the paths as arguments, so no path goes into the
// script text. caddy is the Caddy binary, a name on the PATH of the image
// or an absolute path. incarnation and config are layout paths
// (CheckLayoutPath).
func StartCommand(caddy, incarnation, config string) ([]string, error) {
	for _, p := range []string{incarnation, config} {
		if err := CheckLayoutPath(p); err != nil {
			return nil, err
		}
	}
	if caddy == "" || strings.HasPrefix(caddy, "-") {
		return nil, fmt.Errorf("the Caddy binary %q is not a name or a path", caddy)
	}
	return []string{"/bin/sh", "-ec", startScript, "caddy-start", incarnation, config, caddy}, nil
}

// Startup returns the config that Caddy starts with: the minimal config
// without a thumbprint. The operator puts it into the pod as Caddy's
// config file. The sidecar then loads the full config.
func Startup(l Layout) ([]byte, error) { return Minimal("", StartupMarker, l) }

func checkThumbprint(t string) error {
	if t != "" && !ValidThumbprint(t) {
		return errors.New("the thumbprint is not a base64url SHA-256 thumbprint")
	}
	return nil
}

// AdminSocketMode is the file mode of the admin socket (Caddy's "|mode"
// suffix of a unix address). Without it, Caddy makes the socket 0200, and a
// connect needs write permission, so only Caddy's own UID could use it. With
// 0220, the sidecar connects through the group of the socket folder (the
// fsGroup of the pod), also under another UID.
const AdminSocketMode = "0220"

// ServerID returns the "@id" of a server of the config with marker.
func ServerID(marker, srv string) string { return "kubehz-" + marker + "-" + srv }

func top(l Layout, apps map[string]any) map[string]any {
	return map[string]any{
		"admin": map[string]any{
			"listen": "unix/" + l.AdminSocket + "|" + AdminSocketMode,
			"config": map[string]any{"persist": false},
		},
		"storage": map[string]any{"module": "file_system", "root": l.StorageRoot},
		"apps":    apps,
	}
}

func server(marker, name string, port int, protocols []string, rs []any, tlsPolicies []any) map[string]any {
	s := map[string]any{
		"@id":             ServerID(marker, name),
		"listen":          []string{":" + strconv.Itoa(port)},
		"protocols":       protocols,
		"automatic_https": map[string]any{"disable": true},
		"routes":          rs,
	}
	if tlsPolicies != nil {
		s["tls_connection_policies"] = tlsPolicies
	}
	return s
}

// challengeRoutes answers the challenge path. With a thumbprint, a valid
// token gets <token>.<thumbprint>. Every other request on the path gets
// 404, also when no route of the document would match it.
func challengeRoutes(thumbprint string) []any {
	var out []any
	if thumbprint != "" {
		out = append(out, map[string]any{
			"match": []any{map[string]any{"path_regexp": map[string]any{"name": "acme", "pattern": tokenPattern}}},
			"handle": []any{map[string]any{
				"handler":     "static_response",
				"status_code": 200,
				"headers":     map[string][]string{"Content-Type": {"text/plain"}},
				"body":        "{http.regexp.acme.1}." + thumbprint,
			}},
			"terminal": true,
		})
	}
	out = append(out, map[string]any{
		"match":    []any{map[string]any{"path_regexp": map[string]any{"pattern": "^" + regexp.QuoteMeta(routes.ChallengePath) + "(?s:/.*)?$"}}},
		"handle":   []any{status(404)},
		"terminal": true,
	})
	return out
}

func notFound() map[string]any {
	return map[string]any{"handle": []any{status(404)}, "terminal": true}
}

func status(code int) map[string]any {
	return map[string]any{"handler": "static_response", "status_code": code}
}

// sortByPrecedence orders the routes of one host as the Ingress spec asks:
// the longest match first, and Exact before Prefix for one match length.
// The match length of a Prefix path does not count its trailing slash:
// /api/ and /api match the same requests. The proxy takes the first route
// that matches.
func sortByPrecedence(rs []routes.Route) {
	sort.SliceStable(rs, func(i, j int) bool {
		a, b := rs[i], rs[j]
		if la, lb := matchLength(a), matchLength(b); la != lb {
			return la > lb
		}
		if a.PathType != b.PathType {
			return a.PathType == routes.PathExact
		}
		return a.Path < b.Path
	})
}

func matchLength(r routes.Route) int {
	if r.PathType == routes.PathPrefix {
		return len(strings.TrimSuffix(r.Path, "/"))
	}
	return len(r.Path)
}

// PathPattern returns the regular expression of a route path: the literal
// path, and for Prefix also every path below it. The part below the path
// matches any character, also a decoded newline.
func PathPattern(path string, t routes.PathType) string {
	if t == routes.PathExact {
		return "^" + regexp.QuoteMeta(path) + "$"
	}
	p := strings.TrimSuffix(path, "/")
	if p == "" {
		return "^/(?s:.*)$"
	}
	return "^" + regexp.QuoteMeta(p) + "(?s:/.*)?$"
}

// hostRoute is the route of one host on one listener. On HTTP, a route
// with sslRedirect (the default) redirects to HTTPS, also when the host has
// no usable certificate: then the HTTPS handshake fails, and no request
// goes in plain text. Only a route with sslRedirect false, the tenant's own
// choice, is served on HTTP. The challenge path comes before every host
// route, so a first issuance works.
func hostRoute(host string, rs []routes.Route, scheme string) map[string]any {
	var sub []any
	for _, r := range rs {
		var handle []any
		if scheme == "http" && r.Options.SSLRedirect {
			handle = []any{map[string]any{
				"handler":     "static_response",
				"status_code": 308,
				"headers":     map[string][]string{"Location": {"https://" + host + "{http.request.uri}"}},
			}}
		} else {
			handle = proxy(r, scheme)
		}
		sub = append(sub, map[string]any{
			"match":    []any{map[string]any{"path_regexp": map[string]any{"pattern": PathPattern(r.Path, r.PathType)}}},
			"handle":   handle,
			"terminal": true,
		})
	}
	sub = append(sub, notFound())
	return map[string]any{
		"match":    []any{map[string]any{"host": []string{host}}},
		"handle":   []any{map[string]any{"handler": "subroute", "routes": sub}},
		"terminal": true,
	}
}

// ClientForwardingHeaders are the request headers that the proxy deletes
// before it sets its own. They are Caddy header patterns: "X-Forwarded-*"
// deletes every header with that prefix, also one that no list names. The
// delete is a handler of its own, because in one header operation Caddy
// deletes after it sets.
var ClientForwardingHeaders = []string{"Forwarded", "X-Forwarded-*", "X-Real-Ip"}

func proxy(r routes.Route, scheme string) []any {
	versions := []string{"1.1"}
	if r.Options.BackendProtocol == routes.ProtocolH2C {
		versions = []string{"h2c", "2"}
	}
	idle := strconv.Itoa(int(r.Options.IdleTimeoutSeconds)) + "s"
	return []any{
		map[string]any{"handler": "request_body", "max_size": r.Options.MaxBodyBytes},
		map[string]any{"handler": "headers", "request": map[string]any{"delete": ClientForwardingHeaders}},
		map[string]any{
			"handler":   "reverse_proxy",
			"upstreams": []any{map[string]any{"dial": net.JoinHostPort(r.Backend.ClusterIP, strconv.Itoa(int(r.Backend.Port)))}},
			"transport": map[string]any{
				"protocol":                "http",
				"read_timeout":            idle,
				"write_timeout":           idle,
				"response_header_timeout": strconv.Itoa(int(r.Options.ResponseHeaderTimeoutSeconds)) + "s",
				"versions":                versions,
			},
			"headers": map[string]any{"request": map[string]any{
				"set": map[string][]string{
					"X-Forwarded-For":   {"{http.request.remote.host}"},
					"X-Real-Ip":         {"{http.request.remote.host}"},
					"X-Forwarded-Proto": {scheme},
				},
			}},
		},
	}
}

// WorstCaseSize returns the size of the config of d with a certificate for
// every host, placeholder values of the sidecar's lengths and the default
// layout with stageDir. The edge sizes its documents with it.
func WorstCaseSize(d routes.Document, stageDir string) (int, error) {
	zeros := strings.Repeat("0", 20)
	l := DefaultLayout()
	l.CertFolder = stageDir + "/" + StageFolderName(zeros)
	certs := map[string]bool{}
	for _, r := range d.Routes {
		certs[r.Host] = true
	}
	b, err := Render(Input{Document: d, Thumbprint: strings.Repeat("A", 43), CertHosts: certs, Marker: FullMarker(zeros), Layout: l})
	return len(b), err
}

// encode writes compact JSON: the size budget counts the bytes that Caddy
// gets, and indentation would take half of them.
func encode(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
