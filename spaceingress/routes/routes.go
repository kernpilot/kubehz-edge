// Package routes is the route document of a plain Space's ingress proxy
// (kubehz.cloud/routes/v1): the only input from the edge that reaches the
// proxy on the tenant's nodes.
//
// space-edge builds the document from the Space's Ingress and Service objects
// and writes it into the Secret kubehz-ingress-config of the proxy namespace.
// The render sidecar in each proxy pod parses it again with Parse and turns
// it into the proxy config (package caddycfg). A document can express only
// hosts, paths, a backend ClusterIP and port, and the per-route options. It
// cannot express a handler, a file, a certificate or a challenge answer.
//
// The sidecar runs on the tenant's nodes. So this package, caddycfg and
// sidecar use only the standard library, and they import no package of this
// repository outside spaceingress.
//
// Nothing deploys the proxy yet. Its deployment by the operator will be
// behind the gate KUBEHZ_SPACE_INGRESS, off by default.
package routes

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strings"
)

// APIVersion is the only schema version that Parse accepts.
const APIVersion = "kubehz.cloud/routes/v1"

// Limits of a document. The edge applies the same budgets and leaves out
// what is past them, with an event. The sidecar applies them again and
// drops the routes past them.
const (
	// MaxDocumentBytes is the largest document that Parse reads.
	MaxDocumentBytes = 1 << 20
	// MaxHosts is the number of different hosts of a Space.
	MaxHosts = 50
	// MaxRoutes is the number of routes of a Space.
	MaxRoutes = 200
	// MaxHostLength is the longest host name.
	MaxHostLength = 253
	// MaxPathLength is the longest path.
	MaxPathLength = 256
	// MaxSpaceLength is the longest Space name.
	MaxSpaceLength = 63
)

// Option ranges.
const (
	MinTimeoutSeconds = 1
	MaxTimeoutSeconds = 600
	MinBodyBytes      = 1 << 10
	MaxBodyBytes      = 2 << 30
)

// Option defaults. The edge writes every option, so the sidecar never
// applies a default itself.
const (
	DefaultIdleTimeoutSeconds           = 60
	DefaultResponseHeaderTimeoutSeconds = 60
	DefaultMaxBodyBytes                 = 64 << 20
	DefaultSSLRedirect                  = true
	DefaultBackendProtocol              = ProtocolHTTP
)

// ChallengePath is the HTTP-01 path. The proxy answers it before any route,
// so no route may claim it.
const ChallengePath = "/.well-known/acme-challenge"

// PathType is the match kind of a route.
type PathType string

const (
	// PathExact matches the path exactly, case-sensitive.
	PathExact PathType = "Exact"
	// PathPrefix matches the path and every path below it, element by
	// element: /a matches /a and /a/b, not /ab.
	PathPrefix PathType = "Prefix"
)

// BackendProtocol is the protocol from the proxy to the backend.
type BackendProtocol string

const (
	// ProtocolHTTP is HTTP/1.1.
	ProtocolHTTP BackendProtocol = "HTTP"
	// ProtocolH2C is HTTP/2 without TLS.
	ProtocolH2C BackendProtocol = "H2C"
)

// Document is the route document of one Space.
type Document struct {
	APIVersion string `json:"apiVersion"`
	// Space is the name of the Space. The sidecar refuses a document of
	// another Space as a whole.
	Space string `json:"space"`
	// Generation goes up by one with each new document. The sidecar is
	// Ready only when it serves the generation that is mounted.
	Generation int64   `json:"generation"`
	Routes     []Route `json:"routes"`
}

// Route sends the requests for one host and path to one backend.
type Route struct {
	Host     string   `json:"host"`
	Path     string   `json:"path"`
	PathType PathType `json:"pathType"`
	Backend  Backend  `json:"backend"`
	Options  Options  `json:"options"`
}

// Backend is a Service of the Space: its ClusterIP and its Service port.
type Backend struct {
	ClusterIP string `json:"clusterIP"`
	Port      int32  `json:"port"`
}

// Options are the per-route settings of the Ingress annotations.
type Options struct {
	IdleTimeoutSeconds           int32           `json:"idleTimeoutSeconds"`
	ResponseHeaderTimeoutSeconds int32           `json:"responseHeaderTimeoutSeconds"`
	MaxBodyBytes                 int64           `json:"maxBodyBytes"`
	SSLRedirect                  bool            `json:"sslRedirect"`
	BackendProtocol              BackendProtocol `json:"backendProtocol"`
}

// DefaultOptions returns the options of a route without annotations.
func DefaultOptions() Options {
	return Options{
		IdleTimeoutSeconds:           DefaultIdleTimeoutSeconds,
		ResponseHeaderTimeoutSeconds: DefaultResponseHeaderTimeoutSeconds,
		MaxBodyBytes:                 DefaultMaxBodyBytes,
		SSLRedirect:                  DefaultSSLRedirect,
		BackendProtocol:              DefaultBackendProtocol,
	}
}

// Dropped is a route that Parse left out, and why.
type Dropped struct {
	// Index is the position of the route in the document.
	Index  int    `json:"index"`
	Host   string `json:"host,omitempty"`
	Path   string `json:"path,omitempty"`
	Reason string `json:"reason"`
}

// Parsed is the result of Parse: the document with its valid routes only.
type Parsed struct {
	Document Document
	Dropped  []Dropped
}

// Hosts returns the different hosts of the valid routes, sorted.
func (p *Parsed) Hosts() []string { return p.Document.Hosts() }

// Hosts returns the different hosts of d's routes, sorted.
func (d *Document) Hosts() []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range d.Routes {
		if !seen[r.Host] {
			seen[r.Host] = true
			out = append(out, r.Host)
		}
	}
	sort.Strings(out)
	return out
}

// Marshal writes d as JSON. The edge writes documents only with Marshal.
func Marshal(d Document) ([]byte, error) {
	if d.Routes == nil {
		d.Routes = []Route{}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(d); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Parse reads a route document for the Space space. An error means that
// the document as a whole is refused: the sidecar then serves the minimal
// config. A route that fails its own checks is dropped alone (Parsed.Dropped).
// So is a route whose backend address is not in one of serviceRanges, the
// Service address ranges of the shard: then a faulty edge cannot send
// traffic to a node, a pod or an external address. A route with the
// conflict key (ConflictKey) of an earlier route is dropped too.
//
// The JSON must have exactly the field names of this schema: encoding/json
// matches names without case, so a name in another case or a name that
// occurs twice is refused, and the edge and the sidecar cannot read one
// document in two ways.
func Parse(data []byte, space string, serviceRanges []netip.Prefix) (*Parsed, error) {
	if len(serviceRanges) == 0 {
		return nil, errors.New("the sidecar has no Service address range")
	}
	for _, p := range serviceRanges {
		if !p.IsValid() || p != p.Masked() {
			return nil, fmt.Errorf("the Service address range %s is not a valid network prefix", p)
		}
	}
	if len(data) > MaxDocumentBytes {
		return nil, fmt.Errorf("the document has %d bytes, more than %d", len(data), MaxDocumentBytes)
	}
	if err := CheckSpace(space); err != nil {
		return nil, fmt.Errorf("the sidecar's Space name: %w", err)
	}
	top, err := strictObject(data, []string{"apiVersion", "space", "generation", "routes"})
	if err != nil {
		return nil, fmt.Errorf("the document: %w", err)
	}
	var doc Document
	if err := json.Unmarshal(top["apiVersion"], &doc.APIVersion); err != nil {
		return nil, fmt.Errorf("apiVersion: %w", err)
	}
	if doc.APIVersion != APIVersion {
		return nil, fmt.Errorf("apiVersion %q is not %q", doc.APIVersion, APIVersion)
	}
	if err := json.Unmarshal(top["space"], &doc.Space); err != nil {
		return nil, fmt.Errorf("space: %w", err)
	}
	if doc.Space != space {
		return nil, fmt.Errorf("the document is for the Space %q, not for %q", doc.Space, space)
	}
	if err := json.Unmarshal(top["generation"], &doc.Generation); err != nil {
		return nil, fmt.Errorf("generation: %w", err)
	}
	if doc.Generation < 1 {
		return nil, fmt.Errorf("generation %d is not positive", doc.Generation)
	}
	var raws []json.RawMessage
	if err := json.Unmarshal(top["routes"], &raws); err != nil {
		return nil, fmt.Errorf("routes: %w", err)
	}
	if raws == nil {
		return nil, errors.New("routes: the list is missing (null)")
	}

	out := &Parsed{Document: Document{APIVersion: doc.APIVersion, Space: doc.Space, Generation: doc.Generation, Routes: []Route{}}}
	hosts := map[string]bool{}
	keys := map[string]bool{}
	for i, raw := range raws {
		r, err := parseRoute(raw)
		if err != nil {
			out.Dropped = append(out.Dropped, Dropped{Index: i, Host: r.Host, Path: r.Path, Reason: err.Error()})
			continue
		}
		key := ConflictKey(r)
		switch {
		case !InRanges(r.Backend.ClusterIP, serviceRanges):
			out.Dropped = append(out.Dropped, Dropped{Index: i, Host: r.Host, Path: r.Path,
				Reason: "the backend address " + r.Backend.ClusterIP + " is not in a Service address range of the shard"})
			continue
		case keys[key]:
			out.Dropped = append(out.Dropped, Dropped{Index: i, Host: r.Host, Path: r.Path, Reason: "an earlier route has the same host, path and path type"})
			continue
		case len(out.Document.Routes) >= MaxRoutes:
			out.Dropped = append(out.Dropped, Dropped{Index: i, Host: r.Host, Path: r.Path, Reason: fmt.Sprintf("the Space has more than %d routes", MaxRoutes)})
			continue
		case !hosts[r.Host] && len(hosts) >= MaxHosts:
			out.Dropped = append(out.Dropped, Dropped{Index: i, Host: r.Host, Path: r.Path, Reason: fmt.Sprintf("the Space has more than %d hosts", MaxHosts)})
			continue
		}
		keys[key] = true
		hosts[r.Host] = true
		out.Document.Routes = append(out.Document.Routes, r)
	}
	return out, nil
}

// ConflictKey is the key of a route for the duplicate check of Parse and
// the conflict check of the edge: the host, the path type and the path. A
// Prefix path with a trailing slash matches the same requests as the path
// without it, so the key has no trailing slash.
func ConflictKey(r Route) string {
	p := r.Path
	if r.PathType == PathPrefix && p != "/" {
		p = strings.TrimSuffix(p, "/")
	}
	return r.Host + " " + string(r.PathType) + " " + p
}

// InRanges reports whether the address addr is in one of ranges.
func InRanges(addr string, ranges []netip.Prefix) bool {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return false
	}
	for _, p := range ranges {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// parseRoute reads one route and checks it. On an error, the returned
// route has the host and the path when they were readable.
func parseRoute(raw json.RawMessage) (Route, error) {
	var r Route
	obj, err := strictObject(raw, []string{"host", "path", "pathType", "backend", "options"})
	if err != nil {
		return r, err
	}
	// The host and the path first, so that a later error can name them.
	if err := json.Unmarshal(obj["host"], &r.Host); err != nil {
		return Route{}, fmt.Errorf("host: %w", err)
	}
	if err := json.Unmarshal(obj["path"], &r.Path); err != nil {
		return Route{Host: r.Host}, fmt.Errorf("path: %w", err)
	}
	named := Route{Host: r.Host, Path: r.Path}
	if err := json.Unmarshal(obj["pathType"], &r.PathType); err != nil {
		return named, fmt.Errorf("pathType: %w", err)
	}
	be, err := strictObject(obj["backend"], []string{"clusterIP", "port"})
	if err != nil {
		return named, fmt.Errorf("backend: %w", err)
	}
	if err := json.Unmarshal(be["clusterIP"], &r.Backend.ClusterIP); err != nil {
		return named, fmt.Errorf("backend.clusterIP: %w", err)
	}
	if err := json.Unmarshal(be["port"], &r.Backend.Port); err != nil {
		return named, fmt.Errorf("backend.port: %w", err)
	}
	op, err := strictObject(obj["options"], []string{"idleTimeoutSeconds", "responseHeaderTimeoutSeconds", "maxBodyBytes", "sslRedirect", "backendProtocol"})
	if err != nil {
		return named, fmt.Errorf("options: %w", err)
	}
	for _, f := range []struct {
		key string
		dst any
	}{
		{"idleTimeoutSeconds", &r.Options.IdleTimeoutSeconds},
		{"responseHeaderTimeoutSeconds", &r.Options.ResponseHeaderTimeoutSeconds},
		{"maxBodyBytes", &r.Options.MaxBodyBytes},
		{"sslRedirect", &r.Options.SSLRedirect},
		{"backendProtocol", &r.Options.BackendProtocol},
	} {
		if err := json.Unmarshal(op[f.key], f.dst); err != nil {
			return named, fmt.Errorf("options.%s: %w", f.key, err)
		}
	}
	if err := CheckRoute(r); err != nil {
		return named, err
	}
	return r, nil
}

// strictObject reads raw as one JSON object whose keys are exactly want,
// each one time. It refuses a key in another case, an unknown key, a
// missing key, a key that occurs twice, null, and data after the object.
func strictObject(raw []byte, want []string) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, errors.New("not a JSON object")
	}
	allowed := map[string]bool{}
	for _, k := range want {
		allowed[k] = true
	}
	out := map[string]json.RawMessage{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := tok.(string)
		if !ok {
			return nil, errors.New("a key is not a string")
		}
		if !allowed[key] {
			return nil, fmt.Errorf("unknown field %q", key)
		}
		if _, dup := out[key]; dup {
			return nil, fmt.Errorf("the field %q occurs twice", key)
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, fmt.Errorf("%s: %w", key, err)
		}
		if bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return nil, fmt.Errorf("the field %q is null", key)
		}
		out[key] = v
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("data after the JSON object")
	}
	for _, k := range want {
		if _, ok := out[k]; !ok {
			return nil, fmt.Errorf("the field %q is missing", k)
		}
	}
	return out, nil
}

// CheckRoute checks one route. The edge and the sidecar both use it.
func CheckRoute(r Route) error {
	if _, preview := PreviewNamespace(r.Host); preview {
		if !r.Options.SSLRedirect {
			return errors.New("preview routes require TLS")
		}
	} else if err := CheckHost(r.Host); err != nil {
		return err
	}
	if err := CheckPath(r.Path, r.PathType); err != nil {
		return err
	}
	if err := CheckBackend(r.Backend); err != nil {
		return err
	}
	return CheckOptions(r.Options)
}

// platformZones are kubehz's own zones and lok8s.dev. A tenant host is
// never one of them or below one of them.
var platformZones = []string{"kubehz.cloud", "kubehz.dev", "kubehz.in.net", "kubehz.app", "kubehz.io", "kubehz.page", "lok8s.dev"}

// PlatformZones returns a copy of the platform zones that CheckHost
// refuses, with every name below them. The admission policy builds its list
// from it, so the two cannot drift.
func PlatformZones() []string { return append([]string(nil), platformZones...) }

// ReservedTLDs returns the top-level labels that CheckHost refuses, sorted.
// The admission policy builds its list from it.
func ReservedTLDs() []string {
	out := make([]string, 0, len(reservedTLDs))
	for t := range reservedTLDs {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// reservedTLDs are top-level labels that are not public names: the special
// names of RFC 6761, RFC 6762, RFC 7686 and RFC 9476, .internal and .arpa.
var reservedTLDs = map[string]bool{
	"local": true, "internal": true, "arpa": true, "localhost": true,
	"test": true, "invalid": true, "example": true, "onion": true, "alt": true,
}

// PreviewNamespace recognizes only the internal SNI used by the preview
// gateway. CheckHost still rejects all .invalid names for custom hosts and
// ACME. Ownership must also be checked against the Ingress and Service.
func PreviewNamespace(host string) (string, bool) {
	prefix, ok := strings.CutSuffix(host, ".preview.invalid")
	alias, ns, split := strings.Cut(prefix, ".")
	if !ok || !split || !previewLabel(alias) || !previewLabel(ns) {
		return "", false
	}
	return ns, true
}

func previewLabel(s string) bool {
	if len(s) == 0 || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isLDH(s[i]) {
			return false
		}
	}
	return true
}

// CheckHost checks the syntax of a host name and the reserved lists:
// lowercase ASCII letters, digits and hyphens in labels of 1 to 63
// characters, at least two labels, at most 253 characters. It refuses a
// wildcard, an IP literal, every name under a reserved top-level label
// (reservedTLDs) and every name equal to or below a platform zone. A
// non-ASCII name must be in its A-label form (xn--). It does not check that
// the top-level label exists or that an xn-- label is a valid A-label. A
// name that public DNS does not serve gets no certificate, but public DNS
// is not an access boundary: HTTP routing follows the Host header of the
// request and the route's sslRedirect, so a client that sends the name
// directly reaches a route with sslRedirect false.
func CheckHost(h string) error {
	if h == "" {
		return errors.New("the host is empty")
	}
	if len(h) > MaxHostLength {
		return fmt.Errorf("the host has more than %d characters", MaxHostLength)
	}
	labels := strings.Split(h, ".")
	if len(labels) < 2 {
		return fmt.Errorf("the host %q has only one label", h)
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 {
			return fmt.Errorf("the host %q has an empty label or a label longer than 63 characters", h)
		}
		if l[0] == '-' || l[len(l)-1] == '-' {
			return fmt.Errorf("a label of the host %q starts or ends with a hyphen", h)
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !isLDH(c) {
				return fmt.Errorf("the host %q has a character that is not a lowercase letter, a digit or a hyphen", h)
			}
		}
	}
	tld := labels[len(labels)-1]
	if strings.Trim(tld, "0123456789") == "" {
		return fmt.Errorf("the host %q ends in a number: an IP address is not a host", h)
	}
	if reservedTLDs[tld] {
		return fmt.Errorf("the host %q is not a public name", h)
	}
	for _, z := range platformZones {
		if h == z || strings.HasSuffix(h, "."+z) {
			return fmt.Errorf("the host %q is in the platform zone %s", h, z)
		}
	}
	return nil
}

// CheckPath checks a path of the type t. A path starts with a slash and has
// at most 256 characters from the RFC 3986 path set without percent
// encoding. It refuses '*' and '%' (the proxy matches paths as literal
// text), empty and dot segments, and the challenge path.
func CheckPath(p string, t PathType) error {
	if t != PathExact && t != PathPrefix {
		return fmt.Errorf("the path type %q is not Exact or Prefix", t)
	}
	if p == "" || p[0] != '/' {
		return fmt.Errorf("the path %q does not start with a slash", p)
	}
	if len(p) > MaxPathLength {
		return fmt.Errorf("the path has more than %d characters", MaxPathLength)
	}
	for i := 0; i < len(p); i++ {
		if !pathChar(p[i]) {
			return fmt.Errorf("the path %q has the character %q, which a route path cannot have", p, p[i])
		}
	}
	if strings.Contains(p, "//") || strings.Contains(p, "/./") || strings.Contains(p, "/../") ||
		strings.HasSuffix(p, "/.") || strings.HasSuffix(p, "/..") {
		return fmt.Errorf("the path %q has an empty or a dot segment", p)
	}
	if p == ChallengePath || strings.HasPrefix(p, ChallengePath+"/") {
		return fmt.Errorf("the path %q is the challenge path", p)
	}
	return nil
}

// pathChar reports whether c may occur in a route path: the RFC 3986
// unreserved characters and sub-delimiters, ':', '@' and '/'.
func pathChar(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	return strings.IndexByte("-._~!$&'()+,;=:@/", c) >= 0
}

// CheckBackend checks a backend: a canonical unicast IP address that is not
// loopback, link-local or unspecified, and a port from 1 to 65535.
func CheckBackend(b Backend) error {
	a, err := netip.ParseAddr(b.ClusterIP)
	if err != nil {
		return fmt.Errorf("the backend address %q is not an IP address", b.ClusterIP)
	}
	if a.String() != b.ClusterIP || a.Zone() != "" || a.Is4In6() {
		return fmt.Errorf("the backend address %q is not in its canonical form", b.ClusterIP)
	}
	if a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast() {
		return fmt.Errorf("the backend address %q is not a Service address", b.ClusterIP)
	}
	if b.Port < 1 || b.Port > 65535 {
		return fmt.Errorf("the backend port %d is not from 1 to 65535", b.Port)
	}
	return nil
}

// CheckOptions checks the per-route options against their ranges.
func CheckOptions(o Options) error {
	if o.IdleTimeoutSeconds < MinTimeoutSeconds || o.IdleTimeoutSeconds > MaxTimeoutSeconds {
		return fmt.Errorf("the idle timeout %ds is not from %ds to %ds", o.IdleTimeoutSeconds, MinTimeoutSeconds, MaxTimeoutSeconds)
	}
	if o.ResponseHeaderTimeoutSeconds < MinTimeoutSeconds || o.ResponseHeaderTimeoutSeconds > MaxTimeoutSeconds {
		return fmt.Errorf("the response header timeout %ds is not from %ds to %ds", o.ResponseHeaderTimeoutSeconds, MinTimeoutSeconds, MaxTimeoutSeconds)
	}
	if o.MaxBodyBytes < MinBodyBytes || o.MaxBodyBytes > MaxBodyBytes {
		return fmt.Errorf("the body limit %d is not from %d to %d bytes", o.MaxBodyBytes, MinBodyBytes, MaxBodyBytes)
	}
	if o.BackendProtocol != ProtocolHTTP && o.BackendProtocol != ProtocolH2C {
		return fmt.Errorf("the backend protocol %q is not HTTP or H2C", o.BackendProtocol)
	}
	return nil
}

// isLDH reports whether c is a lowercase letter, a digit or a hyphen: a
// character of a lowercase DNS label.
func isLDH(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-'
}

// CheckSpace checks a Space name: a DNS label of at most 63 characters.
func CheckSpace(s string) error {
	if s == "" || len(s) > MaxSpaceLength {
		return fmt.Errorf("the Space name %q is empty or longer than %d characters", s, MaxSpaceLength)
	}
	if s[0] == '-' || s[len(s)-1] == '-' {
		return fmt.Errorf("the Space name %q starts or ends with a hyphen", s)
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !isLDH(c) {
			return fmt.Errorf("the Space name %q is not a DNS label", s)
		}
	}
	return nil
}
