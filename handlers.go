package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func (a *App) handleInfo(w http.ResponseWriter, r *http.Request) {
	st := a.templates.Stats()
	writeJSON(w, 200, map[string]any{
		"nucleiVersion": a.version,
		"nucleiBin":     a.cfg.NucleiBin,
		"templatesDir":  a.cfg.TemplatesDir,
		"templates":     st.Total,
		"indexReady":    st.Ready,
		"maxScans":      a.cfg.MaxScans,
	})
}

func (a *App) handleTemplates(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	total, items := a.templates.Search(TemplateQuery{
		Q: q.Get("q"), Severity: q.Get("severity"), Type: q.Get("type"), Tag: q.Get("tag"),
		Offset: max(offset, 0), Limit: limit,
	})
	writeJSON(w, 200, map[string]any{"total": total, "items": items, "ready": a.templates.Stats().Ready})
}

func (a *App) handleTemplateStats(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, a.templates.Stats())
}

func (a *App) handleTemplateSource(w http.ResponseWriter, r *http.Request) {
	p, ok := a.templates.Resolve(r.URL.Query().Get("path"))
	if !ok || !(strings.HasSuffix(p, ".yaml") || strings.HasSuffix(p, ".yml")) {
		writeError(w, 404, "template not found")
		return
	}
	b, err := os.ReadFile(p)
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write(b)
}

func (a *App) handleValidate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		YAML string `json:"yaml"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&body); err != nil || strings.TrimSpace(body.YAML) == "" {
		writeError(w, 400, "yaml is required")
		return
	}
	dir, err := os.MkdirTemp("", "nuclei-web-validate-")
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	defer os.RemoveAll(dir)
	p := filepath.Join(dir, "template.yaml")
	if err := os.WriteFile(p, []byte(body.YAML), 0o600); err != nil {
		writeError(w, 500, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, a.cfg.NucleiBin, "-validate", "-t", p, "-nc", "-duc").CombinedOutput()
	// keep nuclei's log lines ([INF], [ERR], ...) and drop the ASCII banner
	var lines []string
	for _, l := range strings.Split(strings.ReplaceAll(string(out), p, "template.yaml"), "\n") {
		if l = strings.TrimSpace(l); strings.HasPrefix(l, "[") && !strings.HasPrefix(l, "[VER]") {
			lines = append(lines, l)
		}
	}
	text := strings.Join(lines, "\n")
	writeJSON(w, 200, map[string]any{"valid": err == nil && !strings.Contains(text, "[ERR]"), "output": text})
}

func (a *App) handleListScans(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, a.scans.List())
}

func (a *App) handleCreateScan(w http.ResponseWriter, r *http.Request) {
	var req ScanRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<20)).Decode(&req); err != nil {
		writeError(w, 400, "invalid JSON: "+err.Error())
		return
	}
	s, err := a.scans.Create(req, a.templates)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	writeJSON(w, 201, map[string]string{"id": s.ID})
}

func (a *App) scanOr404(w http.ResponseWriter, r *http.Request) *Scan {
	s := a.scans.Get(r.PathValue("id"))
	if s == nil {
		writeError(w, 404, "scan not found")
	}
	return s
}

func (a *App) handleGetScan(w http.ResponseWriter, r *http.Request) {
	s := a.scanOr404(w, r)
	if s == nil {
		return
	}
	s.mu.Lock()
	b, err := json.Marshal(s)
	s.mu.Unlock()
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(b)
}

func (a *App) handleStopScan(w http.ResponseWriter, r *http.Request) {
	if !a.scans.Stop(r.PathValue("id")) {
		writeError(w, 404, "scan not found")
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (a *App) handleDeleteScan(w http.ResponseWriter, r *http.Request) {
	if err := a.scans.Delete(r.PathValue("id")); err != nil {
		writeError(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// handleScanEvents streams live scan events as Server-Sent Events.
func (a *App) handleScanEvents(w http.ResponseWriter, r *http.Request) {
	s := a.scanOr404(w, r)
	if s == nil {
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, 500, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	ch, unsub := s.Subscribe()
	defer unsub()
	send := func(e Event) {
		b, _ := json.Marshal(e.Data)
		fmt.Fprintf(w, "event: %s\ndata: %s\n\n", e.Type, b)
		flusher.Flush()
	}
	s.mu.Lock()
	status := s.Status
	s.mu.Unlock()
	send(Event{"status", status})
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case e, ok := <-ch:
			if !ok {
				s.mu.Lock()
				status := s.Status
				s.mu.Unlock()
				send(Event{"end", status})
				return
			}
			send(e)
		case <-ping.C:
			fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		case <-r.Context().Done():
			return
		}
	}
}

type finding struct {
	TemplateID string `json:"template-id"`
	Info       struct {
		Name        string   `json:"name"`
		Severity    string   `json:"severity"`
		Description string   `json:"description"`
		Tags        []string `json:"tags"`
		Reference   []string `json:"reference"`
		Remediation string   `json:"remediation"`
	} `json:"info"`
	Type             string   `json:"type"`
	Host             string   `json:"host"`
	MatchedAt        string   `json:"matched-at"`
	MatcherName      string   `json:"matcher-name"`
	ExtractedResults []string `json:"extracted-results"`
	Timestamp        string   `json:"timestamp"`
	Curl             string   `json:"curl-command"`
}

func (a *App) handleExport(w http.ResponseWriter, r *http.Request) {
	s := a.scanOr404(w, r)
	if s == nil {
		return
	}
	s.mu.Lock()
	raw := append([]json.RawMessage(nil), s.Findings...)
	name, id := s.Name, s.ID
	s.mu.Unlock()

	format := r.URL.Query().Get("format")
	base := "nuclei-" + id
	switch format {
	case "jsonl":
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.Header().Set("Content-Disposition", `attachment; filename="`+base+`.jsonl"`)
		for _, f := range raw {
			_, _ = w.Write(f)
			_, _ = w.Write([]byte("\n"))
		}
	case "csv":
		w.Header().Set("Content-Type", "text/csv")
		w.Header().Set("Content-Disposition", `attachment; filename="`+base+`.csv"`)
		cw := csv.NewWriter(w)
		_ = cw.Write([]string{"severity", "template-id", "name", "type", "host", "matched-at", "matcher", "extracted", "timestamp"})
		for _, rf := range raw {
			var f finding
			_ = json.Unmarshal(rf, &f)
			_ = cw.Write([]string{f.Info.Severity, f.TemplateID, csvSafe(f.Info.Name), f.Type, csvSafe(f.Host), csvSafe(f.MatchedAt), csvSafe(f.MatcherName), csvSafe(strings.Join(f.ExtractedResults, " | ")), f.Timestamp})
		}
		cw.Flush()
	case "md":
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+base+`.md"`)
		fmt.Fprintf(w, "# Nuclei scan report: %s\n\nScan ID: `%s` · Findings: %d\n\n", name, id, len(raw))
		fmt.Fprintln(w, "| Severity | Template | Name | Matched at |\n|---|---|---|---|")
		for _, rf := range raw {
			var f finding
			_ = json.Unmarshal(rf, &f)
			fmt.Fprintf(w, "| %s | `%s` | %s | %s |\n", f.Info.Severity, f.TemplateID, mdCell(f.Info.Name), mdCell(f.MatchedAt))
		}
		for i, rf := range raw {
			var f finding
			_ = json.Unmarshal(rf, &f)
			fmt.Fprintf(w, "\n## %d. [%s] %s\n\n- **Template:** `%s`\n- **Matched at:** %s\n", i+1, strings.ToUpper(f.Info.Severity), f.Info.Name, f.TemplateID, f.MatchedAt)
			if f.MatcherName != "" {
				fmt.Fprintf(w, "- **Matcher:** %s\n", f.MatcherName)
			}
			if len(f.ExtractedResults) > 0 {
				fmt.Fprintf(w, "- **Extracted:** %s\n", strings.Join(f.ExtractedResults, ", "))
			}
			if f.Info.Description != "" {
				fmt.Fprintf(w, "\n%s\n", strings.TrimSpace(f.Info.Description))
			}
			if f.Info.Remediation != "" {
				fmt.Fprintf(w, "\n**Remediation:** %s\n", strings.TrimSpace(f.Info.Remediation))
			}
			for _, ref := range f.Info.Reference {
				fmt.Fprintf(w, "- %s\n", ref)
			}
			if f.Curl != "" {
				fmt.Fprintf(w, "\n```sh\n%s\n```\n", f.Curl)
			}
		}
	default:
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", `attachment; filename="`+base+`.json"`)
		_ = json.NewEncoder(w).Encode(raw)
	}
}

// csvSafe neutralises spreadsheet formula injection from scanned content.
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func mdCell(s string) string {
	return strings.NewReplacer("|", `\|`, "\n", " ").Replace(s)
}
