# AIRadar

AIRadar is a multi-tool toolkit for discovering, inventorying, and auditing AI/ML usage across AWS infrastructure and local endpoints.

This top-level README provides a consolidated overview of all documented modules in this repository.

## What AIRadar Covers

AIRadar combines five operational areas:

1. EC2 runtime inspection via AWS Systems Manager (SSM)
2. ECS/container workload inference from AWS control plane and logs
3. ECS sidecar-based runtime inventory with S3 reporting
4. Local endpoint discovery on Windows and browser/process heuristics
5. AWS AI service API usage auditing from CloudTrail/CloudWatch

## Repository Modules

### 1) ai_ec2_scanner

Purpose:
- Scans EC2 instances for AI workload evidence from host and container runtime context.

Main script:
- `ec2_container_ai_usage_scanner.py`

Detection signals (high level):
- Model-serving processes
- ML library/process arguments
- Model file and cache evidence
- Network/domain indicators (for example model repository access)
- Download/history hints

Outputs:
- `ec2_container_ai_usage_report.json` (detailed evidence)
- `ec2_container_ai_usage_report.csv` (summary)

Use when:
- You need strong runtime-oriented evidence on EC2 instances that are SSM-managed and online.

Reference:
- `ai_ec2_scanner/README.md`

### 2) container_scanner

Purpose:
- Scans ECS tasks without host/SSM access using AWS control-plane metadata plus CloudWatch logs.

Main script:
- `aws_container_ai_usage_scanner.py`

Signal groups:
- Image/package hints
- Model file hints
- Cloud-service permission/usage hints
- Runtime log observation

Outputs:
- `container_ai_usage_report.json`
- `container_ai_usage_report.csv`

Includes:
- `ecs_test_workload/` sample app and task definition for validation.

Use when:
- You need broad ECS visibility without deploying a sidecar or accessing instances directly.

Reference:
- `container_scanner/README.md`

### 3) ai_inventory_final

Purpose:
- Deploys a sidecar agent to ECS services for in-task runtime inventory and centralized S3 reporting.

Main scripts:
- `inventory_sidecar_agent.py`
- `orgwide_sidecar_inventory_deployer.py`
- `pull_all_reports.py`

Flow:
1. Build/push sidecar image
2. Deploy sidecar across target services/accounts/regions
3. Pull latest reports per service

Primary output artifacts:
- Deployment report JSON (`orgwide_sidecar_deploy_report.json` or custom)
- Per-service inventory reports under `reports/`

Use when:
- You want deeper runtime evidence from inside running ECS tasks and recurring inventory collection.

Reference:
- `ai_inventory_final/README.md`

### 4) local_disc

Purpose:
- Performs local machine AI service discovery on Windows.

Scripts:
- `scan_local_ai_quick.ps1` (process + port quick scan)
- `scan_local_ai_services.ps1` (extended scan: process, ports, Docker, GPU, model storage)

Output:
- CSV findings (`ai_services_scan.csv` by default)

Use when:
- You need endpoint-level visibility for likely local AI tools/services.

Reference:
- `local_disc/README.md`

### 5) local_disc/browser

Purpose:
- Heuristic local discovery by combining process, Docker, and browser history evidence.

Main script:
- `discover_local_ai_services.py`

Output:
- `local_ai_discovery_report.csv`

Use when:
- You want user-workstation AI activity context, including web AI service interactions.

Reference:
- `local_disc/browser/README.md`

### 6) usage_tool

Purpose:
- Tracks actual AWS AI service API usage (who used what, when, and estimated cost/tokens where available).

Main script:
- `track_ai_usage.py`

Data sources:
- CloudTrail (recommended)
- CloudWatch Logs (optional for deeper service log detail)

Output:
- `ai_usage.csv` (or custom file/output directory)

Use when:
- You need usage/audit visibility at API-event level across AWS AI services.

Reference:
- `usage_tool/README.md`

## How Modules Complement Each Other

- Runtime evidence on compute:
  - `ai_ec2_scanner` and `ai_inventory_final`
- Control-plane + log inference for containers:
  - `container_scanner`
- Local endpoint and user-surface discovery:
  - `local_disc` and `local_disc/browser`
- API-level usage and cost-oriented audit:
  - `usage_tool`

Together, these provide a layered detection and audit model:
- Infrastructure runtime signals
- Workload metadata/log signals
- Endpoint activity signals
- Cloud API usage signals

## Typical AIRadar Operating Pattern

1. Start with `usage_tool` for account-level AI API activity baseline.
2. Run `container_scanner` for broad ECS coverage.
3. Use `ai_inventory_final` where deeper in-container runtime fidelity is needed.
4. Run `ai_ec2_scanner` for SSM-managed EC2 hosts.
5. Add `local_disc` and `local_disc/browser` for workstation/local host context.

## Notes

- All scanners are heuristic to varying degrees; confidence should be interpreted with module-specific logic.
- IAM permissions and credential strategies differ per module. See each module README for exact requirements.
- Output formats are intentionally CSV + JSON where applicable for both automation and analyst review.
