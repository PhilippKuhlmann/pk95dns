package api

import (
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// proxyList are the reverse proxies in front of the interface whose X-Forwarded-For counts
// (PK95_TRUSTED_PROXIES). Empty: the header is never read.
type proxyList []netip.Prefix

// parseProxies reads IPs and CIDRs separated by commas (or spaces). Invalid entries are logged
// and ignored.
func parseProxies(raw string) proxyList {
	var out proxyList
	for _, f := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' }) {
		if p, err := netip.ParsePrefix(f); err == nil {
			if p.Addr().Is4In6() && p.Bits() >= 96 {
				p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
			}
			out = append(out, p.Masked())
		} else if a, err := netip.ParseAddr(f); err == nil {
			a = a.Unmap().WithZone("")
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		} else {
			slog.Warn("PK95_TRUSTED_PROXIES: Eintrag ist keine IP und kein CIDR, ignoriert", "entry", f)
		}
	}
	return out
}

// trusts expects a normalised address (parseClient).
func (l proxyList) trusts(a netip.Addr) bool {
	for _, p := range l {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// parseClient parses an address; IPv4-mapped IPv6 becomes IPv4, a zone is dropped.
func parseClient(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	return a.Unmap().WithZone(""), err
}

// clientIP is the visitor's address, the key of the login limit: the direct peer, or behind a
// trusted proxy the last entry of X-Forwarded-For that is not a trusted proxy itself. Entries
// further left come from the visitor and can be forged. A missing or invalid header leaves the
// peer. If every entry is trusted, the first one counts, so that visitors inside a trusted
// network keep separate keys.
func (a *API) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if peer, err := parseClient(host); err != nil || !a.proxies.trusts(peer) {
		return host
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	client := host
	for i := len(hops) - 1; i >= 0; i-- {
		hop, err := parseClient(hops[i])
		if err != nil {
			return host
		}
		client = hop.String()
		if !a.proxies.trusts(hop) {
			break
		}
	}
	return client
}
