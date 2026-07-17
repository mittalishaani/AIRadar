#Requires -Version 5.0
<#
.SYNOPSIS
Scans Windows system for running AI services, models, and related processes.

.DESCRIPTION
Checks for:
- Running processes with AI-related keywords (Ollama, vLLM, Stable Diffusion, etc.)
- Listening ports on common AI model server ports
- Docker containers with AI-related names/images
- GPU usage (NVIDIA)
- Large model weight files

.PARAMETER OutputCSV
Path to save results as CSV. Default: ai_services_scan.csv in current directory.

.EXAMPLE
.\scan_local_ai_services.ps1
.\scan_local_ai_services.ps1 -OutputCSV "C:\results\ai_scan.csv"

.NOTES
Run as Administrator for full port enumeration.
#>

param(
    [string]$OutputCSV = "ai_services_scan.csv"
)

$ErrorActionPreference = "SilentlyContinue"

# AI Service Keywords
$AIKeywords = @(
    # Local Model Servers & Frameworks
    "ollama", "lmstudio", "llama", "vllm", "text-generation-webui",
    "kobold", "stable-diffusion", "automatic1111", "comfyui", "invokeai",
    "whisper", "openvino", "onnxruntime", "tensorflow", "pytorch", "torchserve",
    "triton", "mistral", "qdrant", "milvus", "weaviate", "chroma", "langchain",
    "gpt4all", "jan", "anythingllm", "localai", "n8n", "transformers",
    "huggingface", "diffusers", "accelerate", "bitsandbytes",
    # AI Client Apps & IDEs
    "claude", "chatgpt", "cursor", "copilot", "perplexity", "grok", "gemini",
    "deepseek", "openai", "anthropic", "github copilot", "codeium", "tabnine",
    "continue", "aider", "windsurf", "cline"
)

$AIPortHints = @{
    11434 = "Ollama"
    1234  = "LM Studio"
    7860  = "Stable Diffusion / Gradio"
    3000  = "Web UI"
    5000  = "Model/API Server"
    8000  = "Model/API Server"
    8080  = "Model/API Server"
    6333  = "Qdrant"
    19530 = "Milvus"
    8501  = "Streamlit"
}

Write-Host "`n=== Local AI Service Scanner ===" -ForegroundColor Cyan
Write-Host "Scan started at: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" -ForegroundColor Gray

$results = @()

# ============================================================================
# 1. SCAN RUNNING PROCESSES
# ============================================================================
Write-Host "`n[1/5] Scanning running processes..." -ForegroundColor Yellow

$processes = Get-Process | Where-Object { $_.ProcessName -notlike "svchost" -and $_.ProcessName -notlike "system*" }
$aiProcesses = @()

foreach ($proc in $processes) {
    $name = $proc.ProcessName.ToLower()
    $cmdLine = ""
    
    # Get command line if available
    try {
        $cmdLine = (Get-CimInstance Win32_Process -Filter "ProcessId=$($proc.Id)" -ErrorAction SilentlyContinue).CommandLine
    } catch { }
    
    $found = $false
    $detected = @()
    
    foreach ($keyword in $AIKeywords) {
        if ($name -like "*$keyword*" -or $cmdLine -like "*$keyword*") {
            $detected += $keyword
            $found = $true
        }
    }
    
    if ($found) {
        $aiProcesses += $proc
        $uniqueDetected = $detected | Select-Object -Unique
        $detectedStr = $uniqueDetected -join ","
        Write-Host "  [+] $($proc.ProcessName) (PID: $($proc.Id)) - Detected: $detectedStr" -ForegroundColor Green
        
        $results += [PSCustomObject]@{
            ScanTime          = Get-Date -Format 'u'
            Source            = "Process"
            Name              = $proc.ProcessName
            PortOrPID         = $proc.Id
            Status            = "Running"
            MemoryMB          = [math]::Round($proc.WorkingSet / 1MB, 2)
            DetectedServices  = $detectedStr
            URL               = ""
            Notes             = ""
        }
    }
}

if ($aiProcesses.Count -eq 0) {
    Write-Host "  No AI processes detected" -ForegroundColor Gray
}

# ============================================================================
# 2. SCAN LISTENING PORTS
# ============================================================================
Write-Host "`n[2/5] Scanning listening ports..." -ForegroundColor Yellow

try {
    # Get all listening TCP ports
    $netstat = netstat -ano 2>$null | Select-String "LISTENING"
    $listeningPorts = @()
    
    foreach ($line in $netstat) {
        $parts = $line -split '\s+' | Where-Object { $_ }
        if ($parts.Count -ge 4) {
            $localAddr = $parts[1]
            $port = [int]($localAddr -split ':')[-1]
            $pid = [int]$parts[-1]
            
            if ($AIPortHints.ContainsKey($port)) {
                $processObj = Get-Process -Id $pid -ErrorAction SilentlyContinue
                $procName = $processObj.ProcessName
                $hint = $AIPortHints[$port]
                
                Write-Host "  [+] Port $port (PID: $pid) - $procName - Hint: $hint" -ForegroundColor Green
                
                $results += [PSCustomObject]@{
                    ScanTime          = Get-Date -Format 'u'
                    Source            = "Port"
                    Name              = "Port $port"
                    PortOrPID         = $port
                    Status            = "Listening"
                    MemoryMB          = ""
                    DetectedServices  = $hint
                    URL               = "localhost:$port"
                    Notes             = "Process: $procName"
                }
            }
        }
    }
    
    if ($listeningPorts.Count -eq 0) {
        Write-Host "  No AI-related ports listening" -ForegroundColor Gray
    }
} catch {
    Write-Host "  Could not enumerate ports (may require admin)" -ForegroundColor Yellow
}

# ============================================================================
# 3. DOCKER CONTAINERS
# ============================================================================
Write-Host "`n[3/5] Checking Docker containers..." -ForegroundColor Yellow

$dockerInstalled = Get-Command docker -ErrorAction SilentlyContinue

if ($dockerInstalled) {
    try {
        $containers = docker ps --format "{{.Names}}|{{.Image}}|{{.Status}}" 2>$null
        $aiContainers = @()
        
        foreach ($container in $containers) {
            $parts = $container -split '\|'
            if ($parts.Count -ge 2) {
                $name = $parts[0]
                $image = $parts[1]
                $status = $parts[2]
                
                $found = $false
                $detected = @()
                
                foreach ($keyword in $AIKeywords) {
                    if ($name -like "*$keyword*" -or $image -like "*$keyword*") {
                        $detected += $keyword
                        $found = $true
                    }
                }
                
                if ($found) {
                    $aiContainers += $container
                    $uniqueDetected = $detected | Select-Object -Unique
                    $detectedStr = $uniqueDetected -join ","
                    Write-Host "  [+] $name | $image" -ForegroundColor Green
                    
                    $results += [PSCustomObject]@{
                        ScanTime          = Get-Date -Format 'u'
                        Source            = "Docker"
                        Name              = $name
                        PortOrPID         = ""
                        Status            = $status
                        MemoryMB          = ""
                        DetectedServices  = $detectedStr
                        URL               = ""
                        Notes             = "Image: $image"
                    }
                }
            }
        }
        
        if ($aiContainers.Count -eq 0) {
            Write-Host "  No AI Docker containers found" -ForegroundColor Gray
        }
    } catch {
        Write-Host "  Error querying Docker: $_" -ForegroundColor Yellow
    }
} else {
    Write-Host "  Docker not installed" -ForegroundColor Gray
}

# ============================================================================
# 4. GPU USAGE
# ============================================================================
Write-Host "`n[4/5] Checking GPU status..." -ForegroundColor Yellow

$nvidiaInstalled = Get-Command nvidia-smi -ErrorAction SilentlyContinue

if ($nvidiaInstalled) {
    try {
        $gpuOutput = nvidia-smi --query-gpu=index,name,memory.used,memory.total,utilization.gpu --format=csv,nounits,noheader 2>$null
        
        foreach ($line in $gpuOutput) {
            $parts = $line -split ',' | ForEach-Object { $_.Trim() }
            if ($parts.Count -ge 5) {
                $gpuIdx = $parts[0]
                $gpuName = $parts[1]
                $memUsed = [int]$parts[2]
                $memTotal = [int]$parts[3]
                $utilization = [int]$parts[4]
                
                if ($utilization -gt 10) {
                    Write-Host "  [+] GPU ${gpuIdx}: $gpuName - Using ${memUsed}MB / ${memTotal}MB ($utilization% util)" -ForegroundColor Green
                    
                    $results += [PSCustomObject]@{
                        ScanTime          = Get-Date -Format 'u'
                        Source            = "GPU"
                        Name              = "GPU $gpuIdx - $gpuName"
                        PortOrPID         = ""
                        Status            = "Active"
                        MemoryMB          = $memUsed
                        DetectedServices  = "GPU_Active"
                        URL               = ""
                        Notes             = "$memUsed MB / $memTotal MB ($utilization% util)"
                    }
                } else {
                    Write-Host "  GPU ${gpuIdx}: Idle" -ForegroundColor Gray
                }
            }
        }
    } catch {
        Write-Host "  Could not query GPU: $_" -ForegroundColor Yellow
    }
} else {
    Write-Host "  NVIDIA GPU tools not found" -ForegroundColor Gray
}

# ============================================================================
# 5. MODEL WEIGHT FILES (Iterative Stack-Based Search)
# ============================================================================
Write-Host "`n[5/5] Searching for large model files..." -ForegroundColor Yellow

$searchPaths = @(
    "$env:USERPROFILE\.ollama",
    "$env:USERPROFILE\.cache\huggingface",
    "$env:USERPROFILE\AppData\Local\lm-studio",
    "C:\stable-diffusion",
    "C:\ComfyUI"
)

function Find-LargeDirectories {
    param(
        [string]$RootPath,
        [long]$SizeThreshold = 500MB
    )
    
    $largeDir = @()
    
    # Initialize stack with root path and depth
    $stack = New-Object System.Collections.Stack
    $stack.Push(@{Path = $RootPath; Depth = 0})
    
    while ($stack.Count -gt 0) {
        $item = $stack.Pop()
        $currentPath = $item.Path
        $currentDepth = $item.Depth
        
        try {
            # Get immediate subdirectories (non-recursive)
            $dirs = Get-ChildItem -Path $currentPath -Directory -ErrorAction SilentlyContinue
            
            foreach ($dir in $dirs) {
                # Calculate directory size
                try {
                    $size = (Get-ChildItem -Path $dir.FullName -File -Recurse -ErrorAction SilentlyContinue | 
                             Measure-Object -Property Length -Sum).Sum
                    
                    # If directory is large, record it
                    if ($size -gt $SizeThreshold) {
                        $largeDir += [PSCustomObject]@{
                            Path = $dir.FullName
                            Size = $size
                        }
                    }
                } catch { }
                
                # Push subdirectory onto stack for further exploration
                $stack.Push(@{Path = $dir.FullName; Depth = $currentDepth + 1})
            }
        } catch { }
    }
    
    return $largeDir
}

foreach ($path in $searchPaths) {
    if (Test-Path $path) {
        try {
            $found = Find-LargeDirectories -RootPath $path -SizeThreshold 500MB
            
            foreach ($dir in $found) {
                $sizeGB = [math]::Round($dir.Size / 1GB, 2)
                Write-Host "  [+] $($dir.Path) - Size: ${sizeGB}GB" -ForegroundColor Green
                
                $results += [PSCustomObject]@{
                    ScanTime          = Get-Date -Format 'u'
                    Source            = "ModelFile"
                    Name              = (Split-Path -Leaf $dir.Path)
                    PortOrPID         = ""
                    Status            = "Stored"
                    MemoryMB          = $sizeGB * 1024
                    DetectedServices  = "Model_Weights"
                    URL               = $dir.Path
                    Notes             = "Size: ${sizeGB}GB"
                }
            }
        } catch {
            Write-Host "  Error scanning $path : $_" -ForegroundColor Yellow
        }
    }
}

# ============================================================================
# SUMMARY & OUTPUT
# ============================================================================
Write-Host "`n" -ForegroundColor Cyan
Write-Host "=== SUMMARY ===" -ForegroundColor Cyan
Write-Host "Total items detected: $($results.Count)" -ForegroundColor Yellow

if ($results.Count -gt 0) {
    Write-Host "`nDetailed Results:" -ForegroundColor Cyan
    $results | Format-Table -Property Source, Name, DetectedServices, Status -AutoSize
    $csvPath = Join-Path (Get-Location) $OutputCSV
    $results | Export-Csv -Path $csvPath -NoTypeInformation -Force
    Write-Host "`n[+] Results saved to: $csvPath" -ForegroundColor Green
} else {
    Write-Host "No AI services detected on this system." -ForegroundColor Yellow
    # Still create CSV with empty results
    $csvPath = Join-Path (Get-Location) $OutputCSV
    @() | Export-Csv -Path $csvPath -NoTypeInformation -Force
    Write-Host "[+] Empty results saved to: $csvPath" -ForegroundColor Green
}

Write-Host "`nScan completed at: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" -ForegroundColor Gray
