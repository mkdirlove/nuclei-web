package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type ScanRequest struct {
	Name           string   `json:"name"`
	Targets        []string `json:"targets"`
	Templates      []string `json:"templates"` // paths relative to the templates dir
	Tags           string   `json:"tags"`
	ExcludeTags    string   `json:"excludeTags"`
	IDs            string   `json:"ids"`
	Severities     []string `json:"severities"`
	Types          []string `json:"types"`
	CustomTemplate string   `json:"customTemplate"`
	Headers        []string `json:"headers"`
	RateLimit      int      `json:"rateLimit"`
	Concurrency    int      `json:"concurrency"`
	Timeout        int      `json:"timeout"`
	Retries        int      `json:"retries"`
	Interactsh     bool     `json:"interactsh"`
	Headless       bool     `json:"headless"`
	DAST           bool     `json:"dast"`
	Authorized     bool     `json:"authorized"`
}

type Stats struct {
	Percent   int    `json:"percent"`
	Requests  int    `json:"requests"`
	Total     int    `json:"total"`
	Matched   int    `json:"matched"`
	Errors    int    `json:"errors"`
	RPS       int    `json:"rps"`
	Templates int    `json:"templates"`
	Hosts     int    `json:"hosts"`
	Duration  string `json:"duration"`
}

type Scan struct {
	ID         string            `json:"id"`
	Name       string            `json:"name"`
	Status     string            `json:"status"` // queued, running, completed, failed, stopped, interrupted
	CreatedAt  time.Time         `json:"createdAt"`
	StartedAt  *time.Time        `json:"startedAt,omitempty"`
	FinishedAt *time.Time        `json:"finishedAt,omitempty"`
	Request    ScanRequest       `json:"request"`
	Args       []string          `json:"args"`
	Stats      Stats             `json:"stats"`
	Findings   []json.RawMessage `json:"findings"`
	Log        []string          `json:"log"`
	Error      string            `json:"error,omitempty"`

	mu     sync.Mutex
	cancel context.CancelFunc
	subs   map[chan Event]struct{}
}

type ScanSummary struct {
	ID          string         `json:"id"`
	Name        string         `json:"name"`
	Status      string         `json:"status"`
	CreatedAt   time.Time      `json:"createdAt"`
	FinishedAt  *time.Time     `json:"finishedAt,omitempty"`
	Targets     int            `json:"targets"`
	FirstTarget string         `json:"firstTarget"`
	Stats       Stats          `json:"stats"`
	BySeverity  map[string]int `json:"bySeverity"`
}

type Event struct {
	Type string `json:"type"` // finding, stats, log, status
	Data any    `json:"data"`
}

type ScanManager struct {
	cfg   Config
	mu    sync.RWMutex
	scans map[string]*Scan
	slots chan struct{}
}

func NewScanManager(cfg Config) *ScanManager {
	m := &ScanManager{cfg: cfg, scans: map[string]*Scan{}, slots: make(chan struct{}, max(cfg.MaxScans, 1))}
	m.load()
	return m
}

func (m *ScanManager) dir(id string) string { return filepath.Join(m.cfg.DataDir, "scans", id) }

func (m *ScanManager) load() {
	entries, _ := os.ReadDir(filepath.Join(m.cfg.DataDir, "scans"))
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(m.dir(e.Name()), "scan.json"))
		if err != nil {
			continue
		}
		s := &Scan{}
		if json.Unmarshal(b, s) != nil || s.ID != e.Name() {
			continue
		}
		if s.Status == "running" || s.Status == "queued" {
			s.Status = "interrupted"
		}
		s.subs = map[chan Event]struct{}{}
		m.scans[s.ID] = s
	}
}

var (
	listRe  = regexp.MustCompile(`^[A-Za-z0-9_.:*/\-, ]*$`)
	sevSet  = map[string]bool{"info": true, "low": true, "medium": true, "high": true, "critical": true, "unknown": true}
	typeSet = map[string]bool{"dns": true, "file": true, "http": true, "headless": true, "tcp": true, "workflow": true, "ssl": true, "websocket": true, "whois": true, "javascript": true}
)

func cleanList(s string) string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return strings.Join(out, ",")
}

// Create validates a request, builds the nuclei argument list and queues the scan.
func (m *ScanManager) Create(req ScanRequest, idx *TemplateIndex) (*Scan, error) {
	if !req.Authorized {
		return nil, errors.New("you must confirm you are authorized to scan these targets")
	}
	var targets []string
	for _, t := range req.Targets {
		t = strings.TrimSpace(t)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if strings.ContainsAny(t, " \t\r\n") || len(t) > 2048 {
			return nil, fmt.Errorf("invalid target %q", t)
		}
		targets = append(targets, t)
	}
	if len(targets) == 0 {
		return nil, errors.New("at least one target is required")
	}
	if len(targets) > 100000 {
		return nil, errors.New("too many targets (max 100000)")
	}
	req.Targets = targets
	for _, f := range []*string{&req.Tags, &req.ExcludeTags, &req.IDs} {
		*f = cleanList(*f)
		if !listRe.MatchString(*f) {
			return nil, errors.New("tags / ids may only contain letters, digits and - _ . : * /")
		}
	}

	b := make([]byte, 6)
	_, _ = rand.Read(b)
	id := time.Now().UTC().Format("20060102-150405") + "-" + hex.EncodeToString(b)
	dir := m.dir(id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	targetsFile := filepath.Join(dir, "targets.txt")
	if err := os.WriteFile(targetsFile, []byte(strings.Join(targets, "\n")+"\n"), 0o600); err != nil {
		return nil, err
	}

	args := []string{"-l", targetsFile, "-jsonl", "-silent", "-nc", "-duc", "-stats", "-sj", "-si", "2"}
	selected := 0
	for _, rel := range req.Templates {
		p, ok := idx.Resolve(rel)
		if !ok {
			return nil, fmt.Errorf("unknown template %q", rel)
		}
		args = append(args, "-t", p)
		selected++
	}
	if strings.TrimSpace(req.CustomTemplate) != "" {
		p := filepath.Join(dir, "custom-template.yaml")
		if err := os.WriteFile(p, []byte(req.CustomTemplate), 0o600); err != nil {
			return nil, err
		}
		args = append(args, "-t", p)
		selected++
	}
	if selected == 0 {
		// no explicit templates: run the indexed templates dir, narrowed by any filters below.
		args = append(args, "-t", idx.dir)
	}
	if req.Tags != "" {
		args = append(args, "-tags", req.Tags)
	}
	if req.ExcludeTags != "" {
		args = append(args, "-etags", req.ExcludeTags)
	}
	if req.IDs != "" {
		args = append(args, "-id", req.IDs)
	}
	var sevs, types []string
	for _, s := range req.Severities {
		if sevSet[s] {
			sevs = append(sevs, s)
		}
	}
	for _, t := range req.Types {
		if typeSet[t] {
			types = append(types, t)
		}
	}
	req.Severities, req.Types = sevs, types
	if len(sevs) > 0 {
		args = append(args, "-s", strings.Join(sevs, ","))
	}
	if len(types) > 0 {
		args = append(args, "-pt", strings.Join(types, ","))
	}
	var headers []string
	for _, h := range req.Headers {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if !strings.Contains(h, ":") || strings.ContainsAny(h, "\r\n") {
			return nil, fmt.Errorf("invalid header %q (use Name: value)", h)
		}
		headers = append(headers, h)
		args = append(args, "-H", h)
	}
	req.Headers = headers
	if req.RateLimit > 0 {
		args = append(args, "-rl", strconv.Itoa(req.RateLimit))
	}
	if req.Concurrency > 0 {
		args = append(args, "-c", strconv.Itoa(req.Concurrency))
	}
	if req.Timeout > 0 {
		args = append(args, "-timeout", strconv.Itoa(req.Timeout))
	}
	if req.Retries > 0 {
		args = append(args, "-retries", strconv.Itoa(req.Retries))
	}
	if !req.Interactsh {
		args = append(args, "-ni")
	}
	if req.Headless {
		args = append(args, "-headless")
	}
	if req.DAST {
		args = append(args, "-dast")
	}
	if req.Name == "" {
		req.Name = targets[0]
		if len(targets) > 1 {
			req.Name += fmt.Sprintf(" +%d", len(targets)-1)
		}
	}
	if len(req.Name) > 120 {
		req.Name = req.Name[:120]
	}

	s := &Scan{
		ID: id, Name: req.Name, Status: "queued", CreatedAt: time.Now(),
		Request: req, Args: args, Findings: []json.RawMessage{}, Log: []string{},
		subs: map[chan Event]struct{}{},
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	m.mu.Lock()
	m.scans[id] = s
	m.mu.Unlock()
	m.save(s)
	go m.run(ctx, s)
	return s, nil
}

func (m *ScanManager) run(ctx context.Context, s *Scan) {
	select {
	case m.slots <- struct{}{}:
	case <-ctx.Done():
		m.finish(s, "stopped", "")
		return
	}
	defer func() { <-m.slots }()

	cmd := exec.Command(m.cfg.NucleiBin, s.Args...)
	cmd.Dir = m.dir(s.ID)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stdout, _ := cmd.StdoutPipe()
	stderr, _ := cmd.StderrPipe()
	if err := cmd.Start(); err != nil {
		m.finish(s, "failed", err.Error())
		return
	}
	now := time.Now()
	s.mu.Lock()
	s.Status, s.StartedAt = "running", &now
	s.mu.Unlock()
	s.broadcast(Event{"status", "running"})

	stopped := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			// signal the whole process group so nuclei's children exit too
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
			select {
			case <-stopped:
			case <-time.After(5 * time.Second):
				_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			}
		case <-stopped:
		}
	}()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); m.readStream(s, stdout) }()
	go func() { defer wg.Done(); m.readStream(s, stderr) }()

	saveTick := time.NewTicker(5 * time.Second)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-saveTick.C:
				m.save(s)
			case <-done:
				return
			}
		}
	}()
	wg.Wait()
	err := cmd.Wait()
	close(stopped)
	close(done)
	saveTick.Stop()

	switch {
	case ctx.Err() != nil:
		m.finish(s, "stopped", "")
	case err != nil:
		m.finish(s, "failed", err.Error())
	default:
		m.finish(s, "completed", "")
	}
}

// readStream classifies nuclei output lines: findings (JSON with template-id),
// stats (JSON with percent/requests) and everything else as log.
func (m *ScanManager) readStream(s *Scan, r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1024*1024), 64*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		if line[0] == '{' {
			var probe map[string]json.RawMessage
			if json.Unmarshal(line, &probe) == nil {
				if _, ok := probe["template-id"]; ok {
					raw := json.RawMessage(append([]byte(nil), line...))
					s.mu.Lock()
					s.Findings = append(s.Findings, raw)
					s.mu.Unlock()
					s.broadcast(Event{"finding", raw})
					continue
				}
				if _, ok := probe["percent"]; ok {
					st := parseStats(probe)
					s.mu.Lock()
					s.Stats = st
					s.mu.Unlock()
					s.broadcast(Event{"stats", st})
					continue
				}
			}
		}
		text := string(line)
		s.mu.Lock()
		s.Log = append(s.Log, text)
		if len(s.Log) > 500 {
			s.Log = s.Log[len(s.Log)-500:]
		}
		s.mu.Unlock()
		s.broadcast(Event{"log", text})
	}
}

func parseStats(p map[string]json.RawMessage) Stats {
	num := func(k string) int {
		var v any
		_ = json.Unmarshal(p[k], &v)
		switch x := v.(type) {
		case string:
			n, _ := strconv.Atoi(x)
			return n
		case float64:
			return int(x)
		}
		return 0
	}
	var dur string
	_ = json.Unmarshal(p["duration"], &dur)
	return Stats{
		Percent: num("percent"), Requests: num("requests"), Total: num("total"), Matched: num("matched"),
		Errors: num("errors"), RPS: num("rps"), Templates: num("templates"), Hosts: num("hosts"), Duration: dur,
	}
}

func (m *ScanManager) finish(s *Scan, status, errMsg string) {
	now := time.Now()
	s.mu.Lock()
	s.Status, s.FinishedAt, s.Error = status, &now, errMsg
	if status == "completed" {
		s.Stats.Percent = 100
	}
	s.mu.Unlock()
	m.save(s)
	s.broadcast(Event{"status", status})
	s.mu.Lock()
	for ch := range s.subs {
		close(ch)
		delete(s.subs, ch)
	}
	s.mu.Unlock()
}

func (m *ScanManager) save(s *Scan) {
	s.mu.Lock()
	b, err := json.Marshal(s)
	s.mu.Unlock()
	if err != nil {
		log.Printf("save %s: %v", s.ID, err)
		return
	}
	p := filepath.Join(m.dir(s.ID), "scan.json")
	tmp := p + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, p)
	}
}

func (m *ScanManager) Get(id string) *Scan {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.scans[id]
}

func (m *ScanManager) List() []ScanSummary {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := []ScanSummary{}
	for _, s := range m.scans {
		s.mu.Lock()
		sum := ScanSummary{
			ID: s.ID, Name: s.Name, Status: s.Status, CreatedAt: s.CreatedAt, FinishedAt: s.FinishedAt,
			Targets: len(s.Request.Targets), Stats: s.Stats, BySeverity: severityCounts(s.Findings),
		}
		if len(s.Request.Targets) > 0 {
			sum.FirstTarget = s.Request.Targets[0]
		}
		s.mu.Unlock()
		out = append(out, sum)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

func (m *ScanManager) Stop(id string) bool {
	s := m.Get(id)
	if s == nil {
		return false
	}
	s.mu.Lock()
	cancel := s.cancel
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	return true
}

func (m *ScanManager) Delete(id string) error {
	s := m.Get(id)
	if s == nil {
		return errors.New("not found")
	}
	s.mu.Lock()
	active := s.Status == "running" || s.Status == "queued"
	s.mu.Unlock()
	if active {
		return errors.New("stop the scan before deleting it")
	}
	m.mu.Lock()
	delete(m.scans, id)
	m.mu.Unlock()
	return os.RemoveAll(m.dir(id))
}

func (s *Scan) Subscribe() (chan Event, func()) {
	ch := make(chan Event, 256)
	s.mu.Lock()
	active := s.Status == "running" || s.Status == "queued"
	if active {
		s.subs[ch] = struct{}{}
	} else {
		close(ch)
	}
	s.mu.Unlock()
	return ch, func() {
		s.mu.Lock()
		if _, ok := s.subs[ch]; ok {
			delete(s.subs, ch)
			close(ch)
		}
		s.mu.Unlock()
	}
}

func (s *Scan) broadcast(e Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for ch := range s.subs {
		select {
		case ch <- e:
		default: // slow client: drop; it can resync from GET /api/scans/{id}
		}
	}
}

func severityCounts(findings []json.RawMessage) map[string]int {
	c := map[string]int{}
	for _, f := range findings {
		var v struct {
			Info struct {
				Severity string `json:"severity"`
			} `json:"info"`
		}
		if json.Unmarshal(f, &v) == nil {
			c[v.Info.Severity]++
		}
	}
	return c
}
