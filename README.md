<div align="center">

# RedirX

**open redirect scanner with a mutation engine**

[![CI](https://github.com/yourpwnguy/redirx/actions/workflows/ci.yml/badge.svg?style=flat-square)](https://github.com/yourpwnguy/redirx/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/yourpwnguy/redirx?style=flat-square)](https://github.com/yourpwnguy/redirx/releases)
[![Go](https://img.shields.io/badge/go-1.24+-00ADD8?style=flat-square&logo=go)](https://go.dev)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](./LICENSE)

</div>

RedirX is an open redirect scanner with a mutation engine. It takes URLs, swaps every query parameter with redirect payloads, follows the hops, and reports a finding only when two conditions are met: the final landing domain differs from the original domain, and that landing can be traced back to the payload we injected.

The second condition is what keeps false positives down. Many sites bounce every request through a CDN or SSO provider no matter what is in the parameters, and a scanner that only checks the final domain flags all of them. RedirX checks whether the landing actually depends on the payload, so those normal bounces are not reported.

## What you get

- 37 built-in bypass payloads
- A live counter at the bottom of the terminal with speed and ETA
- Per-hop chain capture with status codes, so you can see which hop escaped
- Payload influence checking to filter CDN and SSO false positives
- Optional baseline mode that records where the target legitimately redirects before payloads are sent
- IP redirect classification (loopback, internal, external) when a redirect lands on an IP literal
- JSON lines output for pipelines
- Proxy support for Burp and mitmproxy
- Plain output when stdout is not a terminal, with no escape codes

## Install

Download a binary from [releases](https://github.com/yourpwnguy/redirx/releases). Linux, macOS and Windows builds are available, along with deb, rpm and Arch packages.

Or install with Go:

```bash
go install github.com/yourpwnguy/redirx/cmd/redirx@v2.0.0
```

Or clone and build locally:

```bash
git clone https://github.com/yourpwnguy/redirx && cd redirx
make build
```

## Usage

Scan one URL:

```bash
redirx -u "https://victim.com/login?next=dashboard"
```

Common variations:

```bash
redirx -l urls.txt                          # scan a file of targets
cat recon-urls.txt | redirx -c 50 -v        # scan from stdin, 50 workers, findings only
redirx -l urls.txt --baseline               # run control requests first to reduce false positives
redirx -l urls.txt -j -o results.json       # write JSON lines to a file
redirx -l urls.txt --proxy http://127.0.0.1:8080   # route through Burp or mitmproxy
redirx -l urls.txt -H "Cookie: session=xyz" # scan authenticated areas
```

## All the flags

| Flag | Short | Default | What it does |
|------|-------|---------|--------------|
| `--url` | `-u` | | URL(s) to scan, repeatable |
| `--url-list` | `-l` | | File with one URL per line |
| `--payloads` | `-p` | | Custom payload file, one per line |
| `--concurrency` | `-c` | `5` | Max parallel probes |
| `--timeout` | `-t` | `10` | Request timeout in seconds |
| `--max-redirects` | | `10` | Hop cap per probe |
| `--method` | `-X` | `HEAD` | HTTP method |
| `--proxy` | | | Proxy URL |
| `--header` | `-H` | | Extra headers, repeatable |
| `--vuln-only` | `-v` | | Show only vulnerable results |
| `--baseline` | | | Control requests to filter legitimate redirects |
| `--output` | `-o` | | Output file path |
| `--json` | `-j` | | JSON lines output |
| `--quiet` | `-q` | | No banner or progress output |

## How detection works

1. Collect URLs from flags, a file, or stdin.
2. Generate mutations by combining every parameter with every payload.
3. Send each mutation through a worker pool, following redirects and recording every hop.
4. Compare the landing domain against the original domain using eTLD+1 matching, so `sub.example.co.uk` and `example.co.uk` are treated as the same site.
5. Run the influence check: report a finding only when the landing traces back to the injected payload.
6. If baseline mode is enabled, drop results that match a known legitimate redirect.
7. Report the result as VULN, SAFE, or ERR.

Connection errors are reported as ERR, never as SAFE. A DNS failure, TLS error, or timeout is counted separately because the scan did not complete.

## Payload categories

| Category | Examples |
|----------|----------|
| Scheme-relative | `//google.com`, `///google.com` |
| Userinfo confusion | `//example.com@google.com` |
| Backslash variants | `%5c`, `\\` |
| Tab/CRLF injection | `%09`, `%0d%0a` |
| Dot-segment traversal | `%2f..`, `%2e%2e` |
| Double encoding | `%252f`, `%252e%252e` |
| Protocol manipulation | `/https:`, `/https:/` |
| Path confusion | `/./`, `//\;@` |

To use your own list, pass it with `-p mypayloads.txt`.

## Project layout

```
cmd/redirx                 entry point
cmd/cli                    cobra command, flags, help screen, version stamping

internal/config            scan configuration struct
internal/payload           built-in payload set and file loader
internal/httpclient        HTTP client with per-hop chain capture
internal/detector          mutation, probing, verdicts, domain extraction,
                           influence gate, baselines
internal/output            console writer (live counter, colors), JSON writer
internal/scanner           composition root: worker pool, channels, lifecycle
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for a longer writeup, including how the terminal renderer works.

## Development

```bash
make check              # fmt + vet + lint + race tests + cross build, same as CI
make test-race          # tests under the race detector
make cover              # HTML coverage report
make release-snapshot   # dry run of the release pipeline into dist/
```

Releases are tag driven. Pushing a tag triggers CI:

```bash
git tag v0.2.0 && git push origin v0.2.0
```

## License

MIT
