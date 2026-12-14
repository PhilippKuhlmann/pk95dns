package app

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"

	"pk95dns/internal/demo"
	"pk95dns/internal/netguard"
	"pk95dns/internal/upstream"
)

// Demo mode (PK95_DEMO=1, PK95 UI kit README → Demo mode): the app runs as usual (HTTP API,
// web interface, query log, statistics, list updates, prune jobs) against the sample data of
// internal/demo, created anew in a temporary directory on every start and removed at the
// end. Nothing reaches outside: the network gate is closed (internal/netguard), no DNS port
// is bound, list downloads, the upstream test, upstream health, reverse DNS and the country
// database are stand-ins, and there are no Core events. The configured data directory is
// never touched.

// runDemo starts the demo and blocks until ctx is done.
func runDemo(ctx context.Context, cfg Config) error {
	netguard.Close()
	defer netguard.Open()
	dir, err := os.MkdirTemp("", "pk95dns-demo-")
	if err != nil {
		return fmt.Errorf("Demo-Verzeichnis kann nicht angelegt werden: %w", err)
	}
	defer os.RemoveAll(dir)
	cfg.DataDir = dir
	cfg.NoGeoDownload = true
	cfg.DNSListen = ""
	slog.Info("Demo-Modus: Beispieldaten der Muster GmbH, frisch bei jedem Start; kein DNS-Port, keine Verbindung nach außen.",
		"login", demo.User, "password", demo.Password)

	a, err := newApp(cfg)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		a.st.Close()
		return fmt.Errorf("HTTP-Port %s kann nicht geöffnet werden: %w", cfg.Listen, err)
	}
	return a.run(ctx, ln)
}

// validateOnly is newRouter in demo mode: the settings are checked like a real router would,
// but no router is kept (the DNS server gets none, so it never asks an upstream).
func validateOnly(cfg upstream.Config) (*upstream.Router, error) {
	r, err := upstream.NewRouter(cfg)
	if err != nil {
		return nil, err
	}
	r.Close()
	return nil, nil
}

// demoEnv connects the sample traffic to the running DNS server and settings.
func (a *app) demoEnv() demo.Env {
	return demo.Env{
		Check:       a.dns.Check,
		ClientName:  a.dns.ClientName,
		DisplayName: a.dns.DisplayName,
		Settings:    a.currentSettings,
	}
}

// demoSink hands the sample traffic to the query log and the statistics.
func (a *app) demoSink() demo.Sink {
	return demo.Sink{Log: a.qlog.Add, Record: a.stats.Record, ListBlocked: a.stats.RecordListBlocked}
}
