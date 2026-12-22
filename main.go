// PK95 DNS: network-wide DNS filter (AdGuard Home / Pi-hole style), standalone or under PK95 Core.
package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"
	_ "time/tzdata" // TZ works without /usr/share/zoneinfo (static binary, minimal images)

	"pk95dns/internal/app"
	"pk95dns/internal/demo"
)

// version is set by the image build (-ldflags "-X main.version=…").
var version = "1.1.0"

func main() {
	cfg := app.Config{
		Version:   version,
		Listen:    env("PK95DNS_LISTEN", "0.0.0.0:8053"),
		DNSListen: env("PK95DNS_DNS_LISTEN", ":53"),
		DataDir:   env("PK95DNS_DATA_DIR", "/var/lib/pk95dns"),
		CoreMode:  os.Getenv("PK95_CORE_MODE") == "1",
		CoreURL:   os.Getenv("PK95_CORE_URL"),
		CoreToken: os.Getenv("PK95_CORE_TOKEN"),
		// PK95_UI_URL: HTTPS address of the standalone interface (passkeys), e.g. https://dns.example.com
		UIURL: os.Getenv("PK95_UI_URL"),
		// PK95_TRUSTED_PROXIES: reverse proxies whose X-Forwarded-For counts for the login limit,
		// IPs or CIDRs, e.g. 192.0.2.10
		TrustedProxies: os.Getenv("PK95_TRUSTED_PROXIES"),
		// PK95DNS_GEOIP=off: no country database (no download, no country statistics or blocking)
		NoGeoDownload: os.Getenv("PK95DNS_GEOIP") == "off",
		// PK95DNS_QUERYLOG_MAX_ENTRIES: most query log entries kept (default 10000000, 0 = no limit)
		QuerylogMaxEntries: os.Getenv("PK95DNS_QUERYLOG_MAX_ENTRIES"),
		// PK95_DEMO=1 (true, yes, on): demo with sample data, no DNS port, nothing outgoing;
		// ignored in Core mode
		Demo: demo.Enabled(os.Getenv("PK95_DEMO")),
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := app.Run(ctx, cfg); err != nil {
		log.Fatal(err)
	}
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
