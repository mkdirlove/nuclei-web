package main

import (
	"bufio"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// TemplateMeta is the subset of a nuclei template's metadata used for browsing.
type TemplateMeta struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Severity    string   `json:"severity"`
	Author      string   `json:"author"`
	Tags        []string `json:"tags"`
	Type        string   `json:"type"`
	Path        string   `json:"path"` // relative to the templates dir
	Description string   `json:"description,omitempty"`
	CVE         string   `json:"cve,omitempty"`
	CVSS        string   `json:"cvss,omitempty"`
	search      string
}

type TemplateIndex struct {
	dir   string
	mu    sync.RWMutex
	items []*TemplateMeta
	ready bool
	err   string
}

func NewTemplateIndex(dir string) *TemplateIndex { return &TemplateIndex{dir: dir} }

// protocol keys at the top level of a template, mapped to nuclei's -pt names.
var protocolKeys = map[string]string{
	"http": "http", "requests": "http", "dns": "dns", "tcp": "tcp", "network": "tcp",
	"ssl": "ssl", "headless": "headless", "file": "file", "code": "code",
	"javascript": "javascript", "websocket": "websocket", "whois": "whois", "workflows": "workflow",
	"flow": "",
}

func (t *TemplateIndex) Build() {
	var items []*TemplateMeta
	err := filepath.WalkDir(t.dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if p != t.dir && (strings.HasPrefix(name, ".") || name == "helpers" || name == "profiles") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".yaml") && !strings.HasSuffix(p, ".yml") {
			return nil
		}
		if m := parseTemplate(p); m != nil {
			m.Path, _ = filepath.Rel(t.dir, p)
			m.search = strings.ToLower(strings.Join([]string{m.ID, m.Name, m.Path, m.CVE, m.Author, strings.Join(m.Tags, " ")}, " "))
			items = append(items, m)
		}
		return nil
	})
	sort.Slice(items, func(i, j int) bool { return items[i].Path < items[j].Path })
	t.mu.Lock()
	t.items, t.ready = items, true
	if err != nil {
		t.err = err.Error()
	}
	t.mu.Unlock()
}

// parseTemplate does a light line-based read of the fields we index; it avoids
// a YAML dependency and is fast enough for ~15k templates.
func parseTemplate(path string) *TemplateMeta {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	m := &TemplateMeta{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	section := ""
	var blockKey string // key of a multi-line "|" / ">" value being collected
	var block []string
	flush := func() {
		if blockKey == "description" && m.Description == "" {
			m.Description = strings.TrimSpace(strings.Join(block, " "))
		}
		blockKey, block = "", nil
	}
	for sc.Scan() {
		line := sc.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if blockKey != "" {
			if indent >= 4 {
				block = append(block, trimmed)
				continue
			}
			flush()
		}
		key, val, hasColon := strings.Cut(trimmed, ":")
		val = strings.Trim(strings.TrimSpace(val), `"'`)
		if indent == 0 {
			if !hasColon {
				continue
			}
			section = key
			switch {
			case key == "id":
				m.ID = val
			case m.Type == "":
				if pt, ok := protocolKeys[key]; ok && pt != "" {
					m.Type = pt
				}
			}
			continue
		}
		if section != "info" || !hasColon {
			continue
		}
		switch {
		case indent == 2 && key == "name":
			m.Name = val
		case indent == 2 && key == "severity":
			m.Severity = strings.ToLower(val)
		case indent == 2 && key == "author":
			m.Author = val
		case indent == 2 && key == "tags":
			for _, tg := range strings.Split(val, ",") {
				if tg = strings.TrimSpace(tg); tg != "" {
					m.Tags = append(m.Tags, tg)
				}
			}
		case indent == 2 && key == "description":
			if val == "|" || val == ">" || val == "|-" || val == ">-" {
				blockKey = "description"
			} else {
				m.Description = val
			}
		case key == "cve-id":
			m.CVE = strings.ToUpper(val)
		case key == "cvss-score":
			m.CVSS = val
		}
	}
	flush()
	if m.ID == "" || m.Name == "" {
		return nil
	}
	if m.Severity == "" {
		m.Severity = "unknown"
	}
	if m.Type == "" {
		m.Type = "other"
	}
	if len(m.Description) > 400 {
		m.Description = m.Description[:400] + "…"
	}
	return m
}

type TemplateQuery struct {
	Q, Severity, Type, Tag string
	Offset, Limit          int
}

func (t *TemplateIndex) Search(q TemplateQuery) (total int, out []*TemplateMeta) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	terms := strings.Fields(strings.ToLower(q.Q))
	sevs := splitSet(q.Severity)
	types := splitSet(q.Type)
	tag := strings.ToLower(strings.TrimSpace(q.Tag))
	out = []*TemplateMeta{}
	for _, m := range t.items {
		if len(sevs) > 0 && !sevs[m.Severity] {
			continue
		}
		if len(types) > 0 && !types[m.Type] {
			continue
		}
		if tag != "" && !containsStr(m.Tags, tag) {
			continue
		}
		ok := true
		for _, term := range terms {
			if !strings.Contains(m.search, term) {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		if total >= q.Offset && len(out) < q.Limit {
			out = append(out, m)
		}
		total++
	}
	return total, out
}

type TemplateStats struct {
	Ready      bool           `json:"ready"`
	Total      int            `json:"total"`
	BySeverity map[string]int `json:"bySeverity"`
	ByType     map[string]int `json:"byType"`
	TopTags    []TagCount     `json:"topTags"`
	Error      string         `json:"error,omitempty"`
}

type TagCount struct {
	Tag   string `json:"tag"`
	Count int    `json:"count"`
}

func (t *TemplateIndex) Stats() TemplateStats {
	t.mu.RLock()
	defer t.mu.RUnlock()
	s := TemplateStats{Ready: t.ready, Total: len(t.items), BySeverity: map[string]int{}, ByType: map[string]int{}, Error: t.err}
	tags := map[string]int{}
	for _, m := range t.items {
		s.BySeverity[m.Severity]++
		s.ByType[m.Type]++
		for _, tg := range m.Tags {
			tags[tg]++
		}
	}
	for k, v := range tags {
		s.TopTags = append(s.TopTags, TagCount{k, v})
	}
	sort.Slice(s.TopTags, func(i, j int) bool {
		if s.TopTags[i].Count != s.TopTags[j].Count {
			return s.TopTags[i].Count > s.TopTags[j].Count
		}
		return s.TopTags[i].Tag < s.TopTags[j].Tag
	})
	if len(s.TopTags) > 60 {
		s.TopTags = s.TopTags[:60]
	}
	return s
}

// Resolve maps a relative template path to an absolute one, refusing anything
// that escapes the templates directory.
func (t *TemplateIndex) Resolve(rel string) (string, bool) {
	if rel == "" || filepath.IsAbs(rel) {
		return "", false
	}
	p := filepath.Join(t.dir, filepath.Clean(rel))
	r, err := filepath.Rel(t.dir, p)
	if err != nil || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) {
		return "", false
	}
	if _, err := os.Stat(p); err != nil {
		return "", false
	}
	return p, true
}

func splitSet(s string) map[string]bool {
	set := map[string]bool{}
	for _, v := range strings.Split(strings.ToLower(s), ",") {
		if v = strings.TrimSpace(v); v != "" {
			set[v] = true
		}
	}
	return set
}

func containsStr(list []string, v string) bool {
	for _, x := range list {
		if strings.EqualFold(x, v) {
			return true
		}
	}
	return false
}
