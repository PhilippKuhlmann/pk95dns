// Package netguard is the single gate for every network connection PK95 DNS opens itself:
// upstream queries (plain DNS, DoT, DoH, DoH3, DoQ, bootstrap and system lookups), list and
// GeoIP downloads, Core events and the DNS listeners. Only the HTTP listener of the API and
// web interface is opened elsewhere (internal/app).
//
// In demo mode (PK95_DEMO=1) the gate is closed: every attempt fails with ErrClosed before a
// socket exists, so nothing leaves the process and no DNS port is bound. A test in this
// package makes sure no other code dials, listens or resolves around the gate.
package netguard

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"time"
)

// ErrClosed is returned for every attempt while the gate is closed (demo mode).
var ErrClosed = errors.New("Im Demo-Modus nicht möglich: PK95 DNS baut keine Verbindungen auf")

var (
	closed   atomic.Bool
	observer atomic.Pointer[func(op, network, addr string)]
)

// Close closes the gate (demo mode). Open opens it again (tests).
func Close() { closed.Store(true) }

// Open reopens the gate.
func Open() { closed.Store(false) }

// Closed reports whether the gate is closed.
func Closed() bool { return closed.Load() }

// Observe calls f for every attempt (open or closed) until the returned function is called.
// Tests use it to fail on any use of the network.
func Observe(f func(op, network, addr string)) (stop func()) {
	observer.Store(&f)
	return func() { observer.CompareAndSwap(&f, nil) }
}

// Check reports an attempt (op "dial", "listen", "lookup" or "http") and returns ErrClosed
// while the gate is closed.
func Check(op, network, addr string) error {
	if f := observer.Load(); f != nil {
		(*f)(op, network, addr)
	}
	if closed.Load() {
		return ErrClosed
	}
	return nil
}

// DialContext connects like net.Dialer.DialContext.
func DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if err := Check("dial", network, addr); err != nil {
		return nil, err
	}
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

// ListenUDP opens an unbound UDP socket for an outgoing QUIC connection (laddr nil).
func ListenUDP(network string, raddr netip.AddrPort) (*net.UDPConn, error) {
	if err := Check("dial", network, raddr.String()); err != nil {
		return nil, err
	}
	return net.ListenUDP(network, nil)
}

// LookupNetIP resolves host with the system resolver.
func LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if err := Check("lookup", network, host); err != nil {
		return nil, err
	}
	return net.DefaultResolver.LookupNetIP(ctx, network, host)
}

// Listen and ListenPacket open the DNS server's sockets.
func Listen(network, addr string) (net.Listener, error) {
	if err := Check("listen", network, addr); err != nil {
		return nil, err
	}
	return net.Listen(network, addr)
}

func ListenPacket(network, addr string) (net.PacketConn, error) {
	if err := Check("listen", network, addr); err != nil {
		return nil, err
	}
	return net.ListenPacket(network, addr)
}

// HTTPClient returns a client for downloads and Core events: every request passes the gate,
// and its connections are dialed through DialContext.
func HTTPClient(timeout time.Duration) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DialContext = DialContext
	return &http.Client{Timeout: timeout, Transport: Transport(tr)}
}

// Transport wraps base so that every request passes the gate first.
func Transport(base http.RoundTripper) http.RoundTripper {
	return roundTripper{base: base}
}

type roundTripper struct{ base http.RoundTripper }

func (t roundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := Check("http", "tcp", req.URL.Host); err != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}
	return t.base.RoundTrip(req)
}
