package lists

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"pk95dns/internal/filter"
	"pk95dns/internal/netguard"
)

// ServiceList is the state of the downloaded list of one service.
type ServiceList struct {
	Rules     int    `json:"rules"`      // 0 = not loaded yet
	UpdatedAt int64  `json:"updated_at"` // ms, 0 = never
	LastError string `json:"last_error"`
}

// ServiceLists keeps the lists of the services that are blocked somewhere (filter.Service.List)
// in <data>/lists/service-<id>.txt and hands them to the engine. The list of a service nobody
// blocks is neither downloaded nor held in memory. Safe for concurrent use.
type ServiceLists struct {
	eng    *filter.Engine
	dir    string
	agent  string
	client *http.Client
	urls   map[string]string // service id → address
	wake   chan struct{}
	now    func() time.Time

	loadMu sync.Mutex // one load at a time; guards sets
	sets   map[string]*filter.RuleSet

	mu    sync.Mutex
	used  []string
	state map[string]ServiceList
	tried map[string]time.Time // last failed download
}

// NewServiceLists creates the keeper; client nil = the guarded client of the other lists.
func NewServiceLists(eng *filter.Engine, dataDir, agent string, client *http.Client) *ServiceLists {
	if client == nil {
		client = netguard.HTTPClient(downloadTimeout)
		client.CheckRedirect = checkRedirect
	}
	s := &ServiceLists{eng: eng, dir: filepath.Join(dataDir, "lists"), agent: agent, client: client, urls: map[string]string{},
		wake: make(chan struct{}, 1), now: time.Now, sets: map[string]*filter.RuleSet{}, state: map[string]ServiceList{}, tried: map[string]time.Time{}}
	for _, svc := range filter.Services() {
		if svc.List != "" {
			s.urls[svc.ID] = svc.List
		}
	}
	return s
}

func (s *ServiceLists) path(id string) string { return filepath.Join(s.dir, "service-"+id+".txt") }

// Use tells which services are blocked, for the network or for a client. It returns at once; Run
// does the work.
func (s *ServiceLists) Use(ids []string) {
	var used []string
	for id := range s.urls {
		if slices.Contains(ids, id) {
			used = append(used, id)
		}
	}
	slices.Sort(used)
	s.mu.Lock()
	changed := !slices.Equal(used, s.used)
	s.used = used
	s.mu.Unlock()
	if !changed {
		return
	}
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *ServiceLists) inUse() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.used)
}

// State returns the lists in use by service id.
func (s *ServiceLists) State() map[string]ServiceList {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]ServiceList{}
	for _, id := range s.used {
		out[id] = s.state[id]
	}
	return out
}

func (s *ServiceLists) setState(id string, change func(*ServiceList)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.state[id]
	change(&st)
	s.state[id] = st
}

// Load brings the engine in line with the services in use from the local copies, without a
// download. Called before the DNS server starts, so that a restart leaves no gap.
func (s *ServiceLists) Load() {
	s.loadMu.Lock()
	defer s.loadMu.Unlock()
	used := s.inUse()
	sets := map[string]*filter.RuleSet{}
	for _, id := range used {
		if rs := s.sets[id]; rs != nil {
			sets[id] = rs
			continue
		}
		data, err := os.ReadFile(s.path(id))
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				slog.Warn("lists: local copy unreadable", "service", id, "error", err)
			}
			continue
		}
		at := int64(0)
		if fi, err := os.Stat(s.path(id)); err == nil {
			at = fi.ModTime().UnixMilli()
		}
		rs, _ := filter.Compile([]filter.Source{{NoRewrite: true, ID: 1, Data: data}})
		sets[id] = rs
		s.setState(id, func(st *ServiceList) { st.Rules, st.UpdatedAt = rs.Count(), at })
	}
	if !maps.Equal(sets, s.sets) {
		s.sets = sets
		s.eng.SetServiceLists(maps.Clone(sets))
	}
}

// Run downloads what is missing or older than hours() (0 = only what is missing), right away when
// a service is blocked for the first time, until ctx is done.
func (s *ServiceLists) Run(ctx context.Context, hours func() int) {
	t := time.NewTicker(checkEvery)
	defer t.Stop()
	for {
		s.Load()
		for _, id := range s.inUse() {
			if ctx.Err() == nil && s.due(id, hours()) {
				s.update(ctx, id)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.wake:
		}
	}
}

func (s *ServiceLists) due(id string, hours int) bool {
	s.mu.Lock()
	tried, failed := s.tried[id]
	s.mu.Unlock()
	if failed && s.now().Sub(tried) < minRetry {
		return false
	}
	fi, err := os.Stat(s.path(id))
	return err != nil || hours > 0 && s.now().Sub(fi.ModTime()) >= time.Duration(hours)*time.Hour
}

// update downloads one list; a failed or broken download never replaces a good copy.
func (s *ServiceLists) update(ctx context.Context, id string) {
	err := s.fetch(ctx, id)
	if ctx.Err() != nil {
		return
	}
	s.mu.Lock()
	if err != nil {
		s.tried[id] = s.now()
	} else {
		delete(s.tried, id)
	}
	s.mu.Unlock()
	if err != nil {
		slog.Warn("lists: download failed", "service", id, "error", err)
		s.setState(id, func(st *ServiceList) { st.LastError = err.Error() })
		return
	}
	s.loadMu.Lock()
	delete(s.sets, id)
	s.loadMu.Unlock()
	s.Load()
	s.setState(id, func(st *ServiceList) { st.LastError = "" })
}

func (s *ServiceLists) fetch(ctx context.Context, id string) error {
	ctx, cancel := context.WithTimeout(ctx, downloadTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.urls[id], nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", s.agent)
	resp, err := s.client.Do(req)
	if err != nil {
		return errors.New(transferError(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxListSize+1))
	if err != nil {
		return errors.New(transferError(err))
	}
	if len(data) > maxListSize {
		return errors.New("Liste ist größer als 64 MiB")
	}
	if n, _ := filter.ParseRules(data); n == 0 {
		return errors.New("Die Liste enthält keine gültigen Regeln")
	}
	return writeFile(s.path(id), data)
}
