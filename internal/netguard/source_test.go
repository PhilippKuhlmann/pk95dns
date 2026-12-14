package netguard

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The gate only works if nothing goes around it. This test reads every non-test Go file of
// the module and fails on any use of a standard-library or dependency function that opens a
// connection, a listener or a name lookup, except in this package and at the places listed
// in allowed (each with the reason it can not reach the network on its own).

// forbidden: import path → identifiers that open sockets or resolve names.
var forbidden = map[string][]string{
	"net": {"Dial", "DialTimeout", "DialTCP", "DialUDP", "DialIP", "DialUnix", "Dialer",
		"Listen", "ListenTCP", "ListenUDP", "ListenPacket", "ListenIP", "ListenUnix", "ListenUnixgram",
		"ListenMulticastUDP", "ListenConfig", "Resolver", "DefaultResolver", "LookupHost", "LookupIP",
		"LookupAddr", "LookupCNAME", "LookupMX", "LookupNS", "LookupPort", "LookupSRV", "LookupTXT",
		"ResolveIPAddr", "ResolveTCPAddr", "ResolveUDPAddr", "FileConn", "FileListener", "FilePacketConn"},
	"net/http": {"Get", "Head", "Post", "PostForm", "DefaultClient", "DefaultTransport", "Transport",
		"Client", "ListenAndServe", "ListenAndServeTLS"},
	"crypto/tls":                        {"Dial", "DialWithDialer", "Dialer", "Listen"},
	"github.com/miekg/dns":              {"Client", "Exchange", "ExchangeContext", "ExchangeConn", "Dial", "DialTimeout", "DialWithTLS", "DialTimeoutWithTLS", "ListenAndServe", "ListenAndServeTLS", "ActivateAndServe", "Server", "Transfer"},
	"github.com/quic-go/quic-go":        {"Dial", "DialAddr", "DialAddrEarly", "DialEarly", "Listen", "ListenAddr", "ListenAddrEarly", "ListenEarly", "Transport"},
	"github.com/quic-go/quic-go/http3":  {"Transport", "Server", "ListenAndServeQUIC", "ListenAndServeTLS", "RoundTripper"},
	"golang.org/x/net/proxy":            {"Dial", "FromEnvironment"},
	"github.com/quic-go/quic-go/http09": {"RoundTripper", "Server"},
}

// typeOnly are types: a field or parameter of the type opens nothing, only a value made here
// (T{…}, var x T, new(T)) can, so only those count.
var typeOnly = map[string]bool{
	"http.Client": true, "http.Transport": true, "net.Dialer": true, "net.Resolver": true, "net.ListenConfig": true,
	"tls.Dialer": true, "dns.Client": true, "dns.Server": true, "dns.Transfer": true, "quic.Transport": true,
	"http3.Transport": true, "http3.Server": true, "http3.RoundTripper": true,
}

// allowed: "file: pkg.Name" → why it can not reach the network around the gate.
var allowed = map[string]string{
	"internal/app/app.go: net.Listen":                "the HTTP listener of the API and web interface (incoming, PK95DNS_LISTEN)",
	"internal/app/demo.go: net.Listen":               "the HTTP listener of the demo (incoming, PK95DNS_LISTEN)",
	"internal/upstream/doh.go: http.Transport":       "DialContext is resolver.dial, which dials through netguard.DialContext",
	"internal/upstream/doh.go: http.Client":          "uses the transport above",
	"internal/upstream/doh3.go: http3.Transport":     "Dial is dialQUIC, whose UDP socket comes from netguard.ListenUDP",
	"internal/upstream/quic.go: quic.Transport":      "wraps the UDP socket from netguard.ListenUDP",
	"internal/upstream/plain.go: dns.Client":         "only ExchangeWithConnContext on a connection from netguard.DialContext",
	"internal/lists/lists.go: http.DefaultTransport": "wrapped in netguard.Transport: every request passes the gate first",
	"internal/dnsserver/listen.go: dns.Server":       "serves on the sockets from netguard.Listen and netguard.ListenPacket",
}

func TestNoNetworkAroundTheGate(t *testing.T) {
	_, self, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(self), "..", "..")
	used := map[string]bool{}
	var violations []string
	files := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel == "internal/netguard" || (rel != "." && (strings.HasPrefix(d.Name(), ".") || d.Name() == "node_modules" || d.Name() == "testdata")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		files++
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		imports := map[string]string{} // local name → import path
		for _, im := range f.Imports {
			p, _ := strconv.Unquote(im.Path.Value)
			if _, ok := forbidden[p]; !ok {
				continue
			}
			name := p[strings.LastIndex(p, "/")+1:]
			switch p {
			case "github.com/quic-go/quic-go":
				name = "quic"
			}
			if im.Name != nil {
				name = im.Name.Name
			}
			imports[name] = p
		}
		check := func(e ast.Expr, typeUse bool) {
			sel, ok := e.(*ast.SelectorExpr)
			if !ok {
				return
			}
			x, ok := sel.X.(*ast.Ident)
			if !ok {
				return
			}
			p, ok := imports[x.Name]
			if !ok || typeOnly[x.Name+"."+sel.Sel.Name] && !typeUse {
				return
			}
			for _, bad := range forbidden[p] {
				if sel.Sel.Name != bad {
					continue
				}
				key := rel + ": " + x.Name + "." + bad
				if _, ok := allowed[key]; ok {
					used[key] = true
					continue
				}
				violations = append(violations, fset.Position(sel.Pos()).String()+": "+x.Name+"."+bad)
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CompositeLit: // T{…}, &T{…}
				check(n.Type, true)
			case *ast.ValueSpec: // var x T
				if n.Type != nil {
					check(n.Type, true)
				}
			case *ast.CallExpr: // new(T)
				if id, ok := n.Fun.(*ast.Ident); ok && id.Name == "new" && len(n.Args) == 1 {
					check(n.Args[0], true)
				}
			case *ast.SelectorExpr:
				check(n, false)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 30 {
		t.Fatalf("only %d files scanned from %s", files, root)
	}
	sort.Strings(violations)
	for _, v := range violations {
		t.Errorf("network access around netguard: %s", v)
	}
	// keep the list honest: every exception must still exist
	for key := range allowed {
		if !used[key] {
			t.Errorf("allowed exception no longer used: %s", key)
		}
	}
}
