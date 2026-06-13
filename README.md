# APISonar
![APISonar](APISonar.png)

APISonar is an advanced scanner for API endpoints designed for passive/semi-passive reconnaissance and API mapping.

Instead of just manually inspecting directories, APISonar parses JS bundles and HTML to extract endpoints, HTTP methods, and JSON schemas directly from the code. It handles variable-concatenation out of the box and features built-in liveness probing to see what's actually active. Because it analyzes bundled frontend code directly, APISonar is particularly effective at discovering API endpoints used by applications built with React, Angular, Vue.js, and Next.js, even when those endpoints are not easily discoverable through traditional crawling.

You can also pass it a session cookie for authenticated reconnaissance. This makes it incredibly useful for mapping out internal API surfaces to hunt for authorization flaws like Broken Object Level Authorization (BOLA).

It runs in two ways: an interactive console session for manual testing, or a single-shot CLI mode if you want to run a quick scan without entering the interactive console

>**AUTHORIZED USE ONLY**: This tool is intended solely for authorized security testing. It does not execute exploitation attempts or destructive payloads.

---

## Features

- **Async Asset Crawling** — High-performance concurrent fetching of HTML pages and JavaScript bundles using `aiohttp`
- **Advanced JS Parsing** — 11+ regex extraction patterns covering `fetch()`, `axios`, jQuery, XHR, route definitions, and more
- **De-minification Engine** — Resolves variable-concatenated API paths hidden in optimized Webpack/Turbopack bundles
- **Method Classification** — Score-based HTTP method detection from code context analysis
- **Schema Blueprint Extraction** — Reconstructs expected JSON payloads from Zod, Yup, TypeScript, and inline code patterns
- **Liveness Probing** — Safe baseline requests to verify endpoint responsiveness with status codes and response metrics
- **Auth Reflection Mapping** — Detects broken authentication by comparing authed vs. unauthed responses
- **Directory Fuzzing** — Built-in wordlist of ~200 common API paths
- **Rich CLI Output** — Color-coded tables, progress bars, and summary panels via `rich`
- **JSON Export** — Structured output with full scan metadata
- **Cross-Platform** — Fully compatible with Windows, Linux, and macOS

---

## Comparison to Other Tools

| Feature | APISonar | Burp Suite / ZAP | LinkFinder | Ffuf / Dirb |
|---------|:---:|:---:|:---:|:---:|
| **Static JS Endpoint Extraction** | ✅ | ❌ (Often requires manual crawling) | ✅ | ❌ |
| **Variable De-concatenation** | ✅ | ❌ | ❌ | ❌ |
| **JSON Schema Inference** | ✅ | ❌ | ❌ | ❌ |
| **Automated Auth Reflection** | ✅ | ✅ (Via active scan/plugins) | ❌ | ❌ |
| **Directory Fuzzing** | ✅ (Built-in lists) | ✅ | ❌ | ✅ (Specialized) |
| **Active Exploitation/Intercept**| ❌ (Recon only) | ✅ | ❌ | ❌ |

---

## Installation

```bash
# Clone or download the repository
cd "API Scanner"

# Install dependencies
pip install -r requirements.txt

# Install globally as a CLI tool (Windows / Linux)
pip install -e .

# Install on Linux (Kali / Ubuntu / Debian with PEP 668 managed environments)
pip3 install --break-system-packages -e .
```

## Quick Start

APISonar supports **two execution modes**: an interactive console and a single-shot CLI mode.

### 1. Interactive Console Mode (Recommended)
Launch the interactive, Metasploit-style console by simply running:
```bash
apisonar
```
From within the console, type `-h` or `help` to see options, and run commands just like you would in a terminal (e.g., `Command > -t https://example.com`).

### 2. Single-shot CLI Mode
If you want to run a quick scan without entering the interactive console, or automate it in a script, you can pass arguments directly from your terminal:

```bash
# Basic scan
apisonar -t https://example.com

# Scan with liveness probing
apisonar -t https://example.com --probe

# Authenticated scan with JSON output
apisonar -t https://example.com -c "session=abc123" --probe -o results.json

# Full scan with directory fuzzing and delay
apisonar -t https://example.com --probe --fuzz --delay 1 -o results.json

# Wildcard domain
apisonar -t "*.example.com" --probe
```

## CLI Arguments

| Flag | Type | Default | Description |
|------|------|---------|-------------|
| `-t, --target` | `str` | **Required** | Target URL or wildcard domain |
| `-c, --cookie` | `str` | `None` | Session cookie for authenticated scanning |
| `-o, --output` | `str` | `None` | JSON output file path |
| `--delay` | `float` | `0` | Delay between requests (seconds) |
| `--probe` | `flag` | `False` | Enable liveness probing |
| `--fuzz` | `flag` | `False` | Enable directory fuzzing |
| `--threads` | `int` | `50` | Max concurrent connections |
| `--timeout` | `int` | `15` | Request timeout (seconds) |
| `--user-agent` | `str` | Chrome UA | Custom User-Agent |
| `-h, --help` | `flag` | — | Show help message |
| `-v, --version` | `flag` | — | Show version |

## Architecture

```
api_scanner/
├── main.py       # CLI entry point (argparse)
├── scanner.py    # Core orchestrator (7-phase pipeline)
├── crawler.py    # Async HTML/JS asset fetcher
├── parser.py     # Regex engine + de-minifier + method detection
├── schema.py     # Schema blueprint extraction + type inference
├── prober.py     # Liveness probing + auth reflection
├── output.py     # Rich CLI formatter + JSON exporter
└── utils.py      # URL helpers, constants, validation
```

### Scan Pipeline

```
Phase 1: Crawl    → Fetch target HTML, discover JS/CSS assets
Phase 2: Parse    → Extract endpoints from all fetched assets
Phase 3: Fuzz     → (Optional) Directory fuzzing
Phase 4: Schema   → Extract request body schemas
Phase 5: Probe    → (Optional) Liveness probing
Phase 6: Auth     → (Optional) Authentication reflection
Phase 7: Output   → Display results, export JSON
```

## Output Format

### CLI Output
- Color-coded results table with endpoints, methods, schemas, status codes
- Green (2xx), Yellow (401/403), Red (5xx), Grey (404)
- Summary panel with method/status/auth distribution

### JSON Output
```json
{
  "scan_metadata": {
    "target": "https://example.com",
    "scan_date": "2026-06-12T21:51:00Z",
    "total_endpoints": 42,
    "scan_duration_seconds": 12.5
  },
  "endpoints": [
    {
      "url": "/api/v1/users",
      "method": "POST",
      "schema": {"name": "String", "email": "String"},
      "probe": {"status_code": 401, "content_length": 45},
      "auth": {"classification": "AUTH_REQUIRED"}
    }
  ]
}
```

## Examples

### Scan with No Cookies (default)
1.
![Scan No Cookies](Scan_No_Cookies.png)
2.
![Scan No Cookies 2](Scan_No_Cookies_2.png)

### Scan with Cookies
1.
![Scan With Cookies](Scan_With_Cookies.png)
2.
![Scan With Cookies 2](Scan_With_Cookies_2.png)

### Showing the scans that were saved using the output command in JSON
![APISonar Output JSON](APISonar_Output_JSON.png)

## Legal Disclaimer

This tool is for educational and authorized security testing only. It performs passive/semi-passive reconnaissance without executing destructive payloads. The original author and contributors assume no liability for any misuse, damage, or actions taken by third parties to exploit targeted systems.

## License

Apache License 2.0 — For authorized security testing only.
