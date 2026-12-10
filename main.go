// nuclei-web: a web interface for ProjectDiscovery's nuclei scanner.
//
// It wraps the nuclei CLI binary: scans are launched as nuclei processes,
// their JSONL findings and JSON stats are streamed to the browser over SSE,
// and the local nuclei-templates directory is indexed for browsing.
package main

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"flag"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

//go:embed web
var webFS embed.FS

type Config struct {
	Addr         string
	NucleiBin    string
	TemplatesDir string
	DataDir      string
	Token        string
	MaxScans     int
}

type App struct {
	cfg       Config
	scans     *ScanManager
	templates *TemplateIndex
	version   string
}

func main() {
	home, _ := os.UserHomeDir()
	cfg := Config{}
	flag.StringVar(&cfg.Addr, "addr", "127.0.0.1:8080", "listen address")
	flag.StringVar(&cfg.NucleiBin, "nuclei", "nuclei", "path to the nuclei binary")
	flag.StringVar(&cfg.TemplatesDir, "templates", filepath.Join(home, "nuclei-templates"), "nuclei-templates directory")
	flag.StringVar(&cfg.DataDir, "data", "data", "directory where scans are stored")
	flag.StringVar(&cfg.Token, "token", os.Getenv("NUCLEI_WEB_TOKEN"), "access token (random if empty; env NUCLEI_WEB_TOKEN)")
	flag.IntVar(&cfg.MaxScans, "max-scans", 3, "maximum concurrently running scans")
	flag.Parse()

	bin, err := exec.LookPath(cfg.NucleiBin)
	if err != nil {
		log.Fatalf("nuclei binary not found (%v). Install it: go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest", err)
	}
	// scans run with cmd.Dir set to the scan directory, so every path handed to
	// nuclei (binary, targets file, templates) must be absolute.
	if abs, err := filepath.Abs(bin); err == nil {
		bin = abs
	}
	cfg.NucleiBin = bin
	if abs, err := filepath.Abs(cfg.TemplatesDir); err == nil {
		cfg.TemplatesDir = abs
	}
	if abs, err := filepath.Abs(cfg.DataDir); err == nil {
		cfg.DataDir = abs
	}
	if err := os.MkdirAll(filepath.Join(cfg.DataDir, "scans"), 0o700); err != nil {
		log.Fatal(err)
	}
	if cfg.Token == "" {
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		cfg.Token = hex.EncodeToString(b)
	}

	app := &App{cfg: cfg}
	app.version = nucleiVersion(bin)
	app.templates = NewTemplateIndex(cfg.TemplatesDir)
	go app.templates.Build()
	app.scans = NewScanManager(cfg)

	mux := http.NewServeMux()
	app.routes(mux)

	host, port, _ := net.SplitHostPort(cfg.Addr)
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	log.Printf("nuclei %s | templates: %s", app.version, cfg.TemplatesDir)
	log.Printf("open: http://%s/#token=%s", net.JoinHostPort(host, port), cfg.Token)

	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           securityHeaders(mux),
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Fatal(srv.ListenAndServe())
}

func (a *App) routes(mux *http.ServeMux) {
	static, _ := fs.Sub(webFS, "web")
	mux.Handle("GET /", http.FileServer(http.FS(static)))

	api := func(pattern string, h http.HandlerFunc) { mux.Handle(pattern, a.auth(h)) }
	api("GET /api/info", a.handleInfo)
	api("GET /api/templates", a.handleTemplates)
	api("GET /api/templates/stats", a.handleTemplateStats)
	api("GET /api/template", a.handleTemplateSource)
	api("POST /api/templates/validate", a.handleValidate)
	api("GET /api/scans", a.handleListScans)
	api("POST /api/scans", a.handleCreateScan)
	api("GET /api/scans/{id}", a.handleGetScan)
	api("POST /api/scans/{id}/stop", a.handleStopScan)
	api("DELETE /api/scans/{id}", a.handleDeleteScan)
	api("GET /api/scans/{id}/events", a.handleScanEvents)
	api("GET /api/scans/{id}/export", a.handleExport)
}

// auth requires the access token on every API call, as a bearer header or
// (for EventSource and download links, which cannot set headers) a query param.
// This also stops other websites from driving the scanner via the browser.
func (a *App) auth(next http.HandlerFunc) http.Handler {
	want := []byte(a.cfg.Token)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if got == "" {
			got = r.URL.Query().Get("token")
		}
		if subtle.ConstantTimeCompare([]byte(got), want) != 1 {
			writeError(w, http.StatusUnauthorized, "invalid or missing access token")
			return
		}
		next(w, r)
	})
}

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self'")
		h.ServeHTTP(w, r)
	})
}

var versionRe = regexp.MustCompile(`v\d+\.\d+\.\d+\S*`)

func nucleiVersion(bin string) string {
	out, _ := exec.Command(bin, "-version", "-nc").CombinedOutput()
	if m := versionRe.Find(out); m != nil {
		return string(m)
	}
	return "unknown"
}
