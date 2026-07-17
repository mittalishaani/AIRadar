# Local AI Service Scanner (Windows)

This folder contains PowerShell scanners for detecting local AI-related activity on a Windows machine.

Scripts:
- `scan_local_ai_quick.ps1` (fast 2-step scan: processes + listening ports)
- `scan_local_ai_services.ps1` (full 5-step scan: processes, ports, Docker, GPU, model file storage)

## What It Detects

The scanners use keyword and heuristic matching for:
- AI process names and command lines (for example `ollama`, `vllm`, `stable-diffusion`, `transformers`)
- Common AI service listening ports (for example 11434, 1234, 7860)
- Docker container names/images with AI keywords (full scanner)
- Active NVIDIA GPU utilization (full scanner)
- Large model/cache directories (full scanner)

## How It Works

### `scan_local_ai_quick.ps1`
1. Enumerates running processes and matches AI keywords.
2. Parses `netstat -ano` for listening ports with AI port hints.
3. Writes detected items to CSV.

### `scan_local_ai_services.ps1`
1. Enumerates processes, including command-line matching via `Win32_Process`.
2. Parses `netstat -ano` for listening AI ports.
3. Inspects running Docker containers (`docker ps`) for AI hints.
4. Checks NVIDIA GPU usage (`nvidia-smi`) and reports active GPUs.
5. Searches known model/cache locations for large directories (>= 500 MB).
6. Writes all findings to CSV.

## Run Arguments

Both scripts support the same argument:

- `-OutputCSV <path>`
  - Output CSV file path.
  - Default: `ai_services_scan.csv` in the current directory.

Examples:

```powershell
# Quick scan with default output
.\scan_local_ai_quick.ps1

# Full scan with default output
.\scan_local_ai_services.ps1

# Custom output file
.\scan_local_ai_services.ps1 -OutputCSV "C:\results\ai_scan.csv"
```

## Access and Permissions Required

Minimum:
- Windows PowerShell 5.0+
- Permission to run PowerShell scripts (`Set-ExecutionPolicy` may be needed)

Recommended for full visibility:
- Run PowerShell as Administrator
  - Improves listening port/process mapping visibility.
  - Helps with CIM command-line lookups and system process access.

Optional tools used by full scanner:
- Docker CLI (`docker`) for container detection
- NVIDIA tools (`nvidia-smi`) for GPU detection

If optional tools are missing, scan continues and skips that section.

## Output Format

CSV columns:
- `ScanTime`
- `Source` (`Process`, `Port`, `Docker`, `GPU`, `ModelFile`)
- `Name`
- `PortOrPID`
- `Status`
- `MemoryMB`
- `DetectedServices`
- `URL`
- `Notes`

## Typical Workflow

```powershell
# 1) Quick check
.\scan_local_ai_quick.ps1

# 2) Deeper scan
.\scan_local_ai_services.ps1 -OutputCSV ".\ai_services_scan_full.csv"

# 3) Review CSV
Import-Csv .\ai_services_scan_full.csv | Format-Table -AutoSize
```

## Troubleshooting

- Script blocked by execution policy:
  - `Set-ExecutionPolicy -Scope Process Bypass`
- No port results but services are running:
  - Re-run as Administrator.
- No Docker results:
  - Ensure Docker Desktop/Engine is running and `docker` is in PATH.
- No GPU results:
  - Ensure NVIDIA drivers and `nvidia-smi` are installed.
- Large model folders not detected:
  - Full scanner only checks predefined paths and directories >= 500 MB.

## Notes and Limitations

- Detection is heuristic (keyword-based), not a definitive security audit.
- Port hints are suggestive and may match non-AI services using the same ports.
- Process command-line access may be partial without elevated privileges.
- Model-file scan in full mode is focused on common cache/model locations, not all disks.
