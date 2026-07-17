#Requires -Version 5.0
# Quick AI Service Scanner (minimal model file search)

param([string]$OutputCSV = "ai_services_scan.csv")

$ErrorActionPreference = "SilentlyContinue"

$AIKeywords = @("ollama", "lmstudio", "llama", "vllm", "stable-diffusion", "comfyui", "transformers")
$AIPortHints = @{11434="Ollama"; 1234="LM Studio"; 7860="Stable Diffusion"; 3000="Web UI"; 5000="API Server"; 8000="API Server"; 8080="API Server"}

Write-Host "`n=== Local AI Service Scanner ===" -ForegroundColor Cyan
$results = @()

# 1. PROCESSES
Write-Host "`n[1/2] Scanning processes..." -ForegroundColor Yellow
Get-Process | ForEach-Object {
    $proc = $_
    foreach ($kw in $AIKeywords) {
        if ($proc.ProcessName.ToLower() -like "*$kw*") {
            Write-Host "  [+] Found: $($proc.ProcessName)" -ForegroundColor Green
            $results += [PSCustomObject]@{
                ScanTime = Get-Date -Format 'u'
                Source = "Process"
                Name = $proc.ProcessName
                PortOrPID = $proc.Id
                Status = "Running"
                MemoryMB = [math]::Round($proc.WorkingSet / 1MB, 2)
                DetectedServices = $kw
                URL = ""
                Notes = ""
            }
            break
        }
    }
}

# 2. PORTS
Write-Host "[2/2] Scanning ports..." -ForegroundColor Yellow
$netstat = netstat -ano 2>$null | Select-String "LISTENING"
foreach ($line in $netstat) {
    $parts = $line -split '\s+' | Where-Object { $_ }
    if ($parts.Count -ge 4) {
        $port = [int]($parts[1] -split ':')[-1]
        if ($AIPortHints.ContainsKey($port)) {
            Write-Host "  [+] Port $port listening" -ForegroundColor Green
            $results += [PSCustomObject]@{
                ScanTime = Get-Date -Format 'u'
                Source = "Port"
                Name = "Port $port"
                PortOrPID = $port
                Status = "Listening"
                MemoryMB = ""
                DetectedServices = $AIPortHints[$port]
                URL = "localhost:$port"
                Notes = ""
            }
        }
    }
}

# SAVE
Write-Host "`n=== SUMMARY ===" -ForegroundColor Cyan
Write-Host "Total items detected: $($results.Count)" -ForegroundColor Yellow

if ($results.Count -gt 0) {
    $results | Export-Csv -Path $OutputCSV -NoTypeInformation -Force
    Write-Host "[+] Results saved to: $OutputCSV" -ForegroundColor Green
} else {
    Write-Host "No AI services detected." -ForegroundColor Yellow
}

Write-Host "`nScan completed at: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" -ForegroundColor Gray
