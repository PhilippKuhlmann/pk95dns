package upstream

import (
	"bytes"
	"context"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

const dohMediaType = "application/dns-message"

// Limits of the DoH transports.
const (
	dohMaxIdleConns   = 4
	dohIdleTimeout    = 90 * time.Second
	dohMaxHeaderBytes = 64 << 10
	// dohRetryPause is the first pause before a query goes on after its connection was given
	// up; it doubles each time, six tries take about 0.3 s.
	dohRetryPause = 5 * time.Millisecond
)

// HTTP/2 health check of the DoH connections: after dohPingAfter without any frame from
// the server a PING is sent, and the connection is closed when no answer comes within
// dohPingTimeout. Variables for tests.
var (
	dohPingAfter   = 10 * time.Second
	dohPingTimeout = 5 * time.Second
)

// errRedirect is returned for any HTTP redirect: following one could downgrade the
// transport or send the query to a host the user did not configure.
var errRedirect = errorf("Weiterleitung (HTTP-Redirect) abgelehnt")

// dohUpstream is DNS-over-HTTPS (RFC 8484, POST) over HTTP/2 (HTTP/1.1 when the server
// offers nothing else). It never switches to HTTP/3 by itself (that is h3://).
//
// Hardening: TLS 1.2+, system roots, no way to skip the certificate check; no redirects,
// no cookies, no HTTP proxy (a proxy from the environment would see the target of every
// query and DNS must not depend on it); no compression; status 200 and Content-Type
// application/dns-message required; body at most 65535 bytes; the answer must answer the
// question of the query.
//
// A connection can die silently, e.g. when the internet connection is re-established with
// a new address: nothing is closed and no reset arrives, and the transport would keep
// sending every query into it. Two things notice it: the HTTP/2 health check (PING after
// a quiet period, see dohPingAfter), and like DoH3 a request that times out while nothing
// at all arrived on its connection since it started; that connection is closed at once,
// so the next query dials a fresh one.
type dohUpstream struct {
	spec      Spec
	url       string
	timeout   time.Duration
	transport *http.Transport
	client    *http.Client

	mu    sync.Mutex
	conns map[string]*dohConn // by local address
}

// dohConn is one TCP connection dialed for the transport.
type dohConn struct {
	net.Conn
	u        *dohUpstream
	key      string
	lastRecv time.Time // dial or last response header; guarded by dohUpstream.mu
	once     sync.Once
	givenUp  atomic.Bool // closed because it seems dead, see suspect
}

func (c *dohConn) Close() error {
	c.once.Do(func() {
		c.u.mu.Lock()
		if c.u.conns[c.key] == c {
			delete(c.u.conns, c.key)
		}
		c.u.mu.Unlock()
	})
	return c.Conn.Close()
}

func newDoH(spec Spec, opt Options, res *resolver) *dohUpstream {
	timeout := timeoutOf(opt)
	u := &dohUpstream{
		spec:    spec,
		url:     "https://" + net.JoinHostPort(spec.Host, spec.Port) + spec.Path,
		timeout: timeout,
		conns:   map[string]*dohConn{},
	}
	u.transport = &http.Transport{
		Proxy:              nil, // deliberately: no proxy from the environment
		ForceAttemptHTTP2:  true,
		DisableCompression: true,
		TLSClientConfig:    newTLSConfig(spec.Host),
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			// The URL host is resolved through the bootstrap servers, never the system
			// resolver (which may be this DNS server itself).
			conn, err := res.dial(ctx, spec.Host, spec.Port)
			if err != nil {
				return nil, err
			}
			return u.track(conn), nil
		},
		MaxIdleConns:           dohMaxIdleConns,
		MaxIdleConnsPerHost:    dohMaxIdleConns,
		IdleConnTimeout:        dohIdleTimeout,
		TLSHandshakeTimeout:    timeout,
		ResponseHeaderTimeout:  timeout,
		MaxResponseHeaderBytes: dohMaxHeaderBytes,
		HTTP2: &http.HTTP2Config{
			SendPingTimeout: dohPingAfter,
			PingTimeout:     dohPingTimeout,
		},
	}
	u.client = newDoHClient(u.transport, timeout)
	return u
}

// track registers a dialed connection until it is closed.
func (u *dohUpstream) track(conn net.Conn) net.Conn {
	c := &dohConn{Conn: conn, u: u, key: conn.LocalAddr().String(), lastRecv: time.Now()}
	u.mu.Lock()
	u.conns[c.key] = c
	u.mu.Unlock()
	return c
}

func (u *dohUpstream) lookupConn(info httptrace.GotConnInfo) *dohConn {
	if info.Conn == nil {
		return nil
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.conns[info.Conn.LocalAddr().String()]
}

// newDoHClient returns an http.Client that refuses redirects and has no cookie jar.
func newDoHClient(rt http.RoundTripper, timeout time.Duration) *http.Client {
	return &http.Client{
		Transport: rt,
		Timeout:   timeout,
		Jar:       nil,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errRedirect
		},
	}
}

func (u *dohUpstream) Address() string { return u.spec.Raw }

func (u *dohUpstream) Exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
	ctx, cancel := context.WithTimeout(ctx, u.timeout)
	defer cancel()

	var used atomic.Pointer[dohConn]
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			if c := u.lookupConn(info); c != nil {
				used.Store(c)
			}
		},
		GotFirstResponseByte: func() {
			if c := used.Load(); c != nil {
				u.mu.Lock()
				c.lastRecv = time.Now()
				u.mu.Unlock()
			}
		},
	})
	start := time.Now()
	resp, err := dohExchange(ctx, u.client, u.url, u.spec, req)
	// Another query gave up the connection this one was on: go on with a fresh one. A DNS
	// query can be sent again without harm. The transport may offer the closed connection
	// for a moment longer, until it notices (net.ErrClosed): hence the pauses.
	lost := func() bool {
		c := used.Load()
		return err != nil && (errors.Is(err, net.ErrClosed) || c != nil && c.givenUp.Load())
	}
	for wait := dohRetryPause; lost() && wait <= dohRetryPause<<5; wait *= 2 {
		select {
		case <-ctx.Done():
			return nil, ctxError(ctx, err)
		case <-time.After(wait):
		}
		used.Store(nil)
		start = time.Now()
		resp, err = dohExchange(ctx, u.client, u.url, u.spec, req)
	}
	if err != nil {
		if c := used.Load(); c != nil && u.suspect(ctx, c, start) {
			// Requests still waiting on this connection received nothing either; they go on
			// with a fresh one.
			c.givenUp.Store(true)
			_ = c.Close()
		}
		return nil, ctxError(ctx, err)
	}
	return resp, nil
}

// suspect reports whether a failed request hints at a silently dead connection: it ran
// into its deadline after waiting at least half the upstream timeout and nothing was
// received on c since it started.
func (u *dohUpstream) suspect(ctx context.Context, c *dohConn, start time.Time) bool {
	if !timedOut(ctx) || time.Since(start) < u.timeout/2 {
		return false
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	return c.lastRecv.Before(start)
}

func (u *dohUpstream) Close() error {
	u.transport.CloseIdleConnections()
	return nil
}

// dohExchange sends req as an RFC 8484 POST to url and validates the answer. Shared by
// DoH (HTTP/2) and DoH3.
func dohExchange(ctx context.Context, client *http.Client, url string, spec Spec, req *dns.Msg) (*dns.Msg, error) {
	m, addedOPT := encryptedQuery(req, true) // RFC 8484 4.1: ID 0
	wire, err := m.Pack()
	if err != nil {
		return nil, errorf("Anfrage konnte nicht kodiert werden: %v", err)
	}
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(wire))
	if err != nil {
		return nil, errorf("Ungültige Adresse: %s", spec.Raw)
	}
	hreq.Header.Set("Content-Type", dohMediaType)
	hreq.Header.Set("Accept", dohMediaType)
	hreq.Header.Set("User-Agent", "pk95dns")

	hresp, err := client.Do(hreq)
	if err != nil {
		var ue *upstreamError
		if errors.As(err, &ue) {
			return nil, ue // e.g. the redirect refusal, without the URL prefix of url.Error
		}
		return nil, err
	}
	defer hresp.Body.Close()
	if hresp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(hresp.Body, 4<<10))
		return nil, errorf("HTTP-Status %d von %s", hresp.StatusCode, spec.Host)
	}
	ct := hresp.Header.Get("Content-Type")
	if mt, _, err := mime.ParseMediaType(ct); err != nil || mt != dohMediaType {
		return nil, errorf("Falscher Content-Type von %s: %q (erwartet %s)", spec.Host, ct, dohMediaType)
	}
	if hresp.ContentLength > dns.MaxMsgSize {
		return nil, errorf("Antwort zu groß (%d Bytes)", hresp.ContentLength)
	}
	body, err := io.ReadAll(io.LimitReader(hresp.Body, dns.MaxMsgSize+1))
	if err != nil {
		return nil, err
	}
	if len(body) > dns.MaxMsgSize {
		return nil, errorf("Antwort zu groß (mehr als %d Bytes)", dns.MaxMsgSize)
	}
	resp := new(dns.Msg)
	if err := resp.Unpack(body); err != nil {
		return nil, errorf("Ungültige DNS-Antwort: %v", err)
	}
	if err := checkAnswer(m, resp); err != nil {
		return nil, err
	}
	cleanAnswer(resp, req.Id, addedOPT)
	return resp, nil
}
