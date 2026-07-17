# Local AI Service Discovery (Browser + Process + Docker)

This tool discovers likely AI usage on a local desktop machine using heuristics.

Script:
- `discover_local_ai_services.py`

It combines:
1. Local process inspection
2. Docker container inspection (if Docker is installed)
3. Browser history inspection (Chromium-family, Firefox, Safari)

No third-party Python packages are required.

## What It Detects

- AI tool signatures in process names/commands (for example Ollama, vLLM, ComfyUI)
- AI tool signatures in Docker container names/images
- AI service domain usage in browser history (for example ChatGPT, Claude, Gemini)
- AI model/provider mentions in browser history text (for example GPT, Claude, Llama, Qwen)

The results are heuristic and keyword-based.

## How It Works

1. Enumerates local processes:
   - Windows: `tasklist /V /FO CSV`
   - Linux/macOS: `ps -eo pid=,comm=,args=`
2. Matches AI keywords/signatures against process fields.
3. If Docker is available, reads running containers via:
   - `docker ps --format ...`
4. Locates browser history databases by OS and browser type.
5. Copies each SQLite DB to a temp file (safe read while browser may be open).
6. Queries recent history rows, then matches AI domains/models.
7. Aggregates counts and writes a CSV report.

## Supported Browsers

- Chromium-family (path-based): Chrome, Edge, Brave, Opera, Vivaldi, Arc, Chromium
- Firefox (`places.sqlite`)
- Safari on macOS (`History.db`)

Availability depends on whether local profile/history files exist.

## Run Arguments

All supported CLI arguments:

- `--output <path>`
  - Output CSV path
  - Default: `local_ai_discovery_report.csv`

- `--days-back <int>`
  - Browser-history lookback window in days
  - Default: `30`
  - `0` means no date filter (all fetched rows from each browser query limit)

## Usage

From this folder:

```powershell
python .\discover_local_ai_services.py
```

Examples:

```powershell
# Custom CSV path
python .\discover_local_ai_services.py --output .\local_ai_discovery_report.csv

# Last 7 days only
python .\discover_local_ai_services.py --days-back 7

# Fetch all available rows (subject to per-browser query limit)
python .\discover_local_ai_services.py --days-back 0
```

## Access and Permissions Required

Minimum:
- Python 3.8+
- Permission to execute local commands (`tasklist`/`ps`, optional `docker`)
- Read access to browser profile/history DB files

Recommended:
- Run with the same user profile that owns the browser history files
- Close browsers for best history consistency (not required, because tool uses temp DB copy)

Notes:
- If Docker is not installed or not in PATH, container scanning is skipped.
- If browser history DB cannot be read/copied, that browser is skipped.

## Credentials Required

- No cloud credentials are required.
- No AWS credentials are used by this script.

## Output

CSV columns:
- `scan_time_utc`
- `host`
- `os`
- `source` (`process`, `container`, `browser_history`)
- `browser`
- `pid_or_id`
- `name`
- `image_or_cmd`
- `detected_services`
- `detected_models`
- `url`
- `title`
- `visited_at_utc`

Also prints a terminal summary:
- AI-like process count
- AI-like container count
- Browser AI history hit count
- Detected service/model counts

## Limitations

- Keyword/signature detection can produce false positives or miss non-obvious AI tools.
- Browser history retention and privacy settings affect detection quality.
- Query limits apply per browser fetch inside the script.
- The tool infers likely usage; it is not a forensic proof of model execution.

## Confidence Guidance

Use this quick interpretation when reviewing CSV rows and summary counts:

- Low confidence:
  - Only `browser_history` hits, no matching `process` or `container` evidence.
  - Indicates likely user interaction with AI websites, but not necessarily local model runtime.

- Medium confidence:
  - `process` OR `container` hits are present, but browser evidence is weak or absent.
  - Indicates likely local AI tooling components are running.

- High confidence:
  - Combined evidence across multiple sources, especially:
    - `process` + `container`, or
    - `process` + `browser_history`, or
    - all three (`process`, `container`, `browser_history`).
  - Indicates likely active local AI usage rather than incidental browsing.

Practical tip:
- Prioritize rows where `source=process` and `source=container` agree on similar tools.
- Treat browser-only matches as context, not proof of local model execution.

## Troubleshooting

- `command not found` for Docker:
  - Install Docker Desktop/Engine or ignore container results.
- Browser hits are empty:
  - Verify you are scanning the correct OS user profile and days-back window.
- No process hits but AI apps are running:
  - App/process naming may not match built-in keyword list.

## Quick Validation

```powershell
python .\discover_local_ai_services.py --days-back 14 --output .\local_ai_discovery_report.csv
```

Then open the generated CSV and filter by `source` or `detected_services`.
