# nuclei-web

A browser interface for [ProjectDiscovery nuclei](https://github.com/projectdiscovery/nuclei). It is a
single Go binary (standard library only, frontend embedded) that drives your installed `nuclei` CLI.

## Features

- **Scans**: launch scans against URLs, hosts, IPs or CIDRs. Findings stream in live over Server-Sent
  Events, with progress, RPS and error stats from nuclei's `-stats-json`. Stop, re-run and delete scans.
  Scans persist on disk across restarts.
- **Findings**: filter by severity or text. Each finding opens a detail panel with the description,
  remediation, references, extracted values, the raw request and response, and a `curl` command to reproduce it.
- **Export**: JSON, JSONL, CSV (protected against formula injection) and a Markdown report.
- **Template browser**: indexes your local `nuclei-templates` (about 14k). Search by id, name, CVE, path
  or author. Filter by severity, protocol or tag. View the YAML and pick templates for a scan.
- **Template editor**: write a template, validate it with `nuclei -validate`, and run it against a target.
- **Scan options**: tags, excluded tags, template IDs, severity, protocol type, custom headers and cookies,
  rate limit, concurrency, timeout, retries, Interactsh (OAST), headless and DAST. The form shows the
  equivalent CLI command.

## Requirements

- Go 1.22+
- `nuclei` v3 on `PATH` (`go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest`)
- nuclei-templates (`nuclei -update-templates`, default `~/nuclei-templates`)

## Run

```sh
go build -o nuclei-web .
./nuclei-web                       # listens on 127.0.0.1:8080
```

The server prints a link like `http://127.0.0.1:8080/#token=…`. Open it, and the token is saved in the browser.

| Flag | Default | |
|---|---|---|
| `-addr` | `127.0.0.1:8080` | listen address |
| `-nuclei` | `nuclei` | nuclei binary |
| `-templates` | `~/nuclei-templates` | templates directory |
| `-data` | `data` | where scans are stored |
| `-token` | random (or `$NUCLEI_WEB_TOKEN`) | API access token |
| `-max-scans` | `3` | concurrent scans; extra scans queue |

## Security notes

- Every API call requires the access token. This also stops other websites you visit from using
  your browser to start scans on localhost.
- It binds to loopback by default. If you expose it on a network, put it behind TLS. Anyone with the
  token can run scans from this host, and custom templates (for example the `file` protocol) can read
  files that the server user can access.
- nuclei runs with an argument list, never through a shell. Template paths are confined to the templates
  directory, and tags, IDs and headers are validated.
- `code` protocol templates are not enabled (nuclei needs `-code` and signed templates for them).
- Only scan systems you own or have written permission to test. The UI asks you to confirm this for each scan.

## Layout

```
main.go       server setup, auth, routes
scans.go      scan lifecycle: build args, run nuclei, parse JSONL/stats, persist, SSE fan-out
templates.go  nuclei-templates indexer and search
handlers.go   HTTP API and exports
web/          embedded single-page frontend (vanilla JS, no build step)
```
