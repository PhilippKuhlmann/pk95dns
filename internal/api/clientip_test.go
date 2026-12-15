package api

import (
	"net/http/httptest"
	"testing"
)

func trustedProxies(list string) envOpt {
	return func(d *Deps) { d.TrustedProxies = list }
}

func TestParseProxies(t *testing.T) {
	got := parseProxies("192.0.2.10, 198.51.100.7/24,::ffff:203.0.113.5 ::ffff:203.0.113.64/122, 2001:db8::/32, no-cidr, 192.0.2.0/99,")
	want := []string{"192.0.2.10/32", "198.51.100.0/24", "203.0.113.5/32", "203.0.113.64/26", "2001:db8::/32"}
	if len(got) != len(want) {
		t.Fatalf("%v, want %v", got, want)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Errorf("%v, want %v", got[i], want[i])
		}
	}
	if l := parseProxies(""); len(l) != 0 {
		t.Errorf("empty variable trusts %v", l)
	}
}

func TestClientIP(t *testing.T) {
	const list = "192.0.2.10, 198.51.100.0/24, 2001:db8:1::/48"
	for _, tc := range []struct {
		name, trusted, peer string
		xff                 []string
		want                string
	}{
		{"default: header ignored", "", "192.0.2.10:1234", []string{"203.0.113.5"}, "192.0.2.10"},
		{"default: loopback is not trusted", "", "127.0.0.1:1234", []string{"203.0.113.5"}, "127.0.0.1"},
		{"untrusted peer, forged header", list, "203.0.113.9:1234", []string{"203.0.113.5"}, "203.0.113.9"},
		{"trusted peer", list, "192.0.2.10:1234", []string{"203.0.113.5"}, "203.0.113.5"},
		{"trusted peer, no header", list, "192.0.2.10:1234", nil, "192.0.2.10"},
		{"trusted peer, empty header", list, "192.0.2.10:1234", []string{""}, "192.0.2.10"},
		{"trusted peer, invalid header", list, "192.0.2.10:1234", []string{"203.0.113.5, unknown"}, "192.0.2.10"},
		{"invalid entry before a trusted one", list, "192.0.2.10:1234", []string{"unknown, 198.51.100.7"}, "192.0.2.10"},
		{"forged left part", list, "192.0.2.10:1234", []string{"203.0.113.77, 203.0.113.5"}, "203.0.113.5"},
		{"forged left part, invalid", list, "192.0.2.10:1234", []string{"nonsense, 203.0.113.5"}, "203.0.113.5"},
		{"forged trusted address on the left", list, "192.0.2.10:1234", []string{"198.51.100.7, 203.0.113.5"}, "203.0.113.5"},
		{"chain of proxies", list, "192.0.2.10:1234", []string{"203.0.113.77, 203.0.113.5, 198.51.100.7"}, "203.0.113.5"},
		{"several header lines", list, "192.0.2.10:1234", []string{"203.0.113.77", "203.0.113.5", "198.51.100.7"}, "203.0.113.5"},
		{"only trusted entries", list, "192.0.2.10:1234", []string{"198.51.100.8, 198.51.100.7"}, "198.51.100.8"},
		{"mapped peer and entry", list, "[::ffff:192.0.2.10]:1234", []string{"::ffff:203.0.113.5"}, "203.0.113.5"},
		{"IPv6", list, "[2001:db8:1::1]:1234", []string{"2001:db8:2::5"}, "2001:db8:2::5"},
	} {
		a := &API{proxies: parseProxies(tc.trusted)}
		r := httptest.NewRequest("POST", "/login", nil)
		r.RemoteAddr = tc.peer
		for _, v := range tc.xff {
			r.Header.Add("X-Forwarded-For", v)
		}
		if got := a.clientIP(r); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
}

// Two visitors behind a trusted proxy do not lock each other out; a forged left part does not
// get around the limit. Without PK95_TRUSTED_PROXIES they share the proxy's address as before.
func TestLoginLimitBehindProxy(t *testing.T) {
	login := func(e *env, xff, password string) int {
		return e.do("POST", "/api/login", map[string]string{"username": "admin", "password": password},
			noCookie(), remote("192.0.2.10:1234"), header("X-Forwarded-For", xff)).Code
	}
	e := newEnv(t, trustedProxies("192.0.2.10"))
	e.createUser("admin", "start-password-123")
	for i := 0; i < loginFailures; i++ {
		if c := login(e, "203.0.113."+string(rune('1'+i))+", 203.0.113.50", "wrong-password-1"); c != 401 {
			t.Fatalf("attempt %d: %d", i, c)
		}
	}
	if c := login(e, "203.0.113.99, 203.0.113.50", "start-password-123"); c != 429 {
		t.Errorf("first visitor: %d, want 429", c)
	}
	if c := login(e, "203.0.113.60", "start-password-123"); c != 200 {
		t.Errorf("second visitor: %d, want 200", c)
	}

	e = newEnv(t)
	e.createUser("admin", "start-password-123")
	for i := 0; i < loginFailures; i++ {
		login(e, "203.0.113.50", "wrong-password-1")
	}
	if c := login(e, "203.0.113.60", "start-password-123"); c != 429 {
		t.Errorf("without trusted proxies: %d, want 429", c)
	}

	// not used under Core
	if e = newEnv(t, trustedProxies("192.0.2.10"), func(d *Deps) { d.CoreMode, d.CoreToken = true, "core-token-for-tests" }); e.api.proxies != nil {
		t.Errorf("Core mode trusts %v", e.api.proxies)
	}
}
