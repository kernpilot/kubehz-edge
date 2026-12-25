package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/kernpilot/kubehz-edge/spaceingress/caddycfg"
)

// The limits of the admin requests. Each request has its own deadline, so
// one step of the loop has a known worst time: a load takes at most
// loadTimeout, and an ID check or a stop at most queryTimeout. The dial is
// part of that time.
const (
	loadTimeout  = 5 * time.Second
	queryTimeout = time.Second
	dialTimeout  = time.Second
)

// ErrConfigTooLarge is the error of a load of a config with more than
// caddycfg.MaxRenderedBytes bytes. Admin.Load sends no request then. The
// loop counts it as a refusal (isRefusal).
var ErrConfigTooLarge = fmt.Errorf("the config has more than %d bytes", caddycfg.MaxRenderedBytes)

// processKey is the context key of the process key that the requests of a
// context must reach.
type processKey struct{}

// withProcessKey returns ctx with the key of the Caddy process (see
// readIncarnation) that its requests must reach. Empty: no process is
// known, and no request goes out.
func withProcessKey(ctx context.Context, key string) context.Context {
	return context.WithValue(ctx, processKey{}, key)
}

func processKeyFrom(ctx context.Context) string {
	k, _ := ctx.Value(processKey{}).(string)
	return k
}

// errProcessChanged: the incarnation file has the key of another process
// than the expected one. errNoProcess: the request has no process key.
var (
	errProcessChanged = errors.New("another caddy process started")
	errNoProcess      = errors.New("no caddy process is known yet")
	errNoKeyFile      = errors.New("the incarnation file does not exist")
)

// keyRE is a key of the start command of the Caddy container: a version 4
// UUID (caddycfg.StartCommand).
var keyRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// maxKeyFile is the most bytes of an incarnation file that a key read
// takes. A key with its newline has 37 bytes, so a longer file is no key.
const maxKeyFile = 64

// readIncarnation returns a reader of the key in the incarnation file at
// path. The reader gives errNoKeyFile when the file does not exist, and
// another error when it cannot read the file or the file holds no key. It
// does not follow a symbolic link, and it does not read a file that is not
// a regular file: a read of a FIFO with a writer can wait without end.
func readIncarnation(path string) func() (string, error) {
	return func() (string, error) {
		f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if errors.Is(err, fs.ErrNotExist) {
			return "", errNoKeyFile
		}
		if err != nil {
			return "", err
		}
		defer func() { _ = f.Close() }()
		st, err := f.Stat()
		if err != nil {
			return "", err
		}
		if !st.Mode().IsRegular() {
			return "", errors.New("the incarnation file is not a regular file")
		}
		b, err := io.ReadAll(io.LimitReader(f, maxKeyFile))
		if err != nil {
			return "", err
		}
		k := strings.TrimSuffix(string(b), "\n")
		if !keyRE.MatchString(k) {
			return "", errors.New("the incarnation file holds no key")
		}
		return k, nil
	}
}

// notSentError is the error of a request that did not reach Caddy: it had
// no process key, the dial failed, or the incarnation file has the key of
// another process. So the request did not change Caddy's config.
type notSentError struct{ err error }

func (e *notSentError) Error() string { return "the request was not sent: " + e.err.Error() }
func (e *notSentError) Unwrap() error { return e.err }

// isNotSent reports whether a request did not reach Caddy for certain.
func isNotSent(err error) bool {
	var n *notSentError
	return errors.As(err, &n)
}

// Admin talks to Caddy's admin API on its unix socket.
type Admin struct {
	client       *http.Client
	loadTimeout  time.Duration
	queryTimeout time.Duration
	// readKey reads the key of the Caddy process (readIncarnation).
	readKey func() (string, error)
}

// NewAdmin returns a client for the admin socket at path. incarnation is
// the file in which the start command of the Caddy container writes the key
// of the process (caddycfg.StartCommand). A request goes out only with a
// process key in its context (withProcessKey), and only when the file has
// that key before and after the connect. Else the request is not sent.
// The process of a key starts after its key is in the file, and the
// processes of older keys exited before that. So when both reads give the
// key, the connection goes to the process of the key: a newer process
// starts only after a newer key is in the file, and the socket of an older
// one has no listener (the dial fails).
func NewAdmin(path, incarnation string) *Admin {
	d := net.Dialer{Timeout: dialTimeout}
	a := &Admin{
		loadTimeout:  loadTimeout,
		queryTimeout: queryTimeout,
		readKey:      readIncarnation(incarnation),
	}
	a.client = &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			want := processKeyFrom(ctx)
			if want == "" {
				return nil, &notSentError{errNoProcess}
			}
			if a.key() != want {
				return nil, &notSentError{errProcessChanged}
			}
			c, err := d.DialContext(ctx, "unix", path)
			if err != nil {
				return nil, &notSentError{err}
			}
			if a.key() != want {
				_ = c.Close()
				return nil, &notSentError{errProcessChanged}
			}
			return c, nil
		},
		DisableKeepAlives: true,
	}}
	return a
}

// key is the key of the Caddy process, or "" when the incarnation file
// cannot be read or holds no key.
func (a *Admin) key() string {
	k, _ := a.readKey()
	return k
}

// RefusalError is an answer of Caddy with an HTTP error status: Caddy read
// the request and refused it. A config that Caddy refuses leaves Caddy on
// its previous config. The error has only the status: Caddy's answer can
// quote the config, so the sidecar does not log it.
type RefusalError struct {
	Status int
}

func (e *RefusalError) Error() string {
	return fmt.Sprintf("caddy refused the request (HTTP %d)", e.Status)
}

// isRefusal reports whether a load did not change Caddy's config for
// certain: Caddy refused it, or the sidecar did not send it. Any other
// error leaves the result of the load unknown.
func isRefusal(err error) bool {
	var r *RefusalError
	return errors.As(err, &r) || errors.Is(err, ErrConfigTooLarge)
}

// adminOrigin is the URL base for the unix socket. Caddy does not check the
// Host or the Origin of a request on a unix socket; `caddy reload` sends
// this host as well.
const adminOrigin = "http://127.0.0.1"

// Load replaces Caddy's config with cfg. It sends the request of
// `caddy reload --force`: Cache-Control must-revalidate makes Caddy load
// the config also when it is the same as the running one, so the TLS app
// reads the certificate folder again. A config over the size limit is not
// sent.
func (a *Admin) Load(ctx context.Context, cfg []byte) error {
	if len(cfg) > caddycfg.MaxRenderedBytes {
		return ErrConfigTooLarge
	}
	ctx, cancel := context.WithTimeout(ctx, a.loadTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, adminOrigin+"/load", bytes.NewReader(cfg))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cache-Control", "must-revalidate")
	return a.do(req)
}

// Stop stops Caddy. Its container then restarts with its startup config.
func (a *Admin) Stop(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, a.queryTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, adminOrigin+"/stop", nil)
	if err != nil {
		return err
	}
	return a.do(req)
}

// HasID reports whether the running config has an object with the "@id"
// id. Caddy answers 404 for an unknown ID.
func (a *Admin) HasID(ctx context.Context, id string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, a.queryTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, adminOrigin+"/id/"+url.PathEscape(id), nil)
	if err != nil {
		return false, err
	}
	err = a.do(req)
	if err == nil {
		return true, nil
	}
	if r, ok := err.(*RefusalError); ok && r.Status == http.StatusNotFound {
		return false, nil
	}
	return false, err
}

func (a *Admin) do(req *http.Request) error {
	resp, err := a.client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode >= 400 {
		return &RefusalError{Status: resp.StatusCode}
	}
	return nil
}
