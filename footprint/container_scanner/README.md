# AWS Container AI Usage Scanner

Non-SSM ECS scanner that infers AI workload usage from control plane + logs.

The scanner evaluates four signal groups:
1. Image and package hints
2. Model file hints
3. Cloud service usage inferred from task role permissions
4. Runtime log observation

If you need true inside-container inspection, see In-Container Agent Mode below.

## Requirements

- Python 3.8+
- boto3
- AWS credentials with required IAM permissions

Install:

```bash
pip install -r requirements.txt
```

## Credentials and Access

Use placeholders in examples and replace with your own values:
- `<AWS_PROFILE>`
- `<ROLE_ARN>`
- `<EXTERNAL_ID>`

Credential sources supported by boto3:
- Environment variables (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, optional `AWS_SESSION_TOKEN`)
- Shared profile files (`~/.aws/credentials`, `~/.aws/config`) with `--profile`
- Instance role credentials (if running scanner on EC2)

Optional cross-account mode:
- Use `--role-arn` to assume a target role
- Use `--external-id` if trust policy enforces it

The scanner API path is:
- `sts:GetCallerIdentity`
- optional `sts:AssumeRole`
- `ec2:DescribeRegions`
- `ecs:ListClusters`, `ecs:ListTasks`, `ecs:DescribeTasks`, `ecs:DescribeTaskDefinition`
- `logs:FilterLogEvents`
- `ecr:DescribeImages`, `ecr:DescribeImageScanFindings` (best-effort enrichment)
- `iam:ListAttachedRolePolicies`, `iam:GetPolicy`, `iam:GetPolicyVersion`, `iam:ListRolePolicies`, `iam:GetRolePolicy` (best-effort enrichment)

## IAM Permissions

### Minimum required to run successfully

- `sts:GetCallerIdentity`
- `ec2:DescribeRegions`
- `ecs:ListClusters`
- `ecs:ListTasks`
- `ecs:DescribeTasks`
- `ecs:DescribeTaskDefinition`
- `logs:FilterLogEvents`

### Recommended for full detection coverage

- `ecr:DescribeImages`
- `ecr:DescribeImageScanFindings`
- `iam:ListAttachedRolePolicies`
- `iam:GetPolicy`
- `iam:GetPolicyVersion`
- `iam:ListRolePolicies`
- `iam:GetRolePolicy`

### Required only when using --role-arn

- `sts:AssumeRole` on target role ARN

### Cross-account trust requirements

If using `--role-arn`, target role trust policy must allow your caller principal. Include external ID condition if required by your organization.

## Usage

From this folder:

```bash
python aws_container_ai_usage_scanner.py
```

## All Run Arguments

- `--regions REGION [REGION ...]`
  - Regions to scan. If omitted, scanner resolves all enabled account regions.

- `--clusters CLUSTER [CLUSTER ...]`
  - Optional cluster names/ARNs. If omitted, all clusters in region are scanned.

- `--profile PROFILE`
  - AWS shared profile name.

- `--role-arn ARN`
  - Role to assume before scanning.

- `--external-id ID`
  - External ID used with `--role-arn`.

- `--max-tasks-per-cluster N`
  - Maximum RUNNING tasks scanned per cluster. Default: `200`.

- `--include-stopped-tasks`
  - Also scan STOPPED tasks for historical runtime evidence.

- `--max-stopped-tasks-per-cluster N`
  - Maximum STOPPED tasks scanned per cluster when enabled. Default: `100`.

- `--max-log-events N`
  - Maximum CloudWatch log events read per container stream. Default: `80`.

- `--log-lookback-hours N`
  - Lookback window when explicit start/end are not provided. Default: `24`.

- `--log-start ISO_UTC`
  - Explicit log window start in UTC ISO-8601.

- `--log-end ISO_UTC`
  - Explicit log window end in UTC ISO-8601.

- `--runtime-observation`
  - Enable additional runtime weighting from log evidence.

- `--output-json PATH`
  - JSON output path. Default: `container_ai_usage_report.json`.

- `--output-csv PATH`
  - CSV output path. Default: `container_ai_usage_report.csv`.

## Common Examples

```bash
# Scan specific regions
python aws_container_ai_usage_scanner.py --regions us-east-1 us-west-2

# Scan selected ECS clusters
python aws_container_ai_usage_scanner.py --regions us-east-1 --clusters prod-cluster

# Include stopped tasks and widen runtime window
python aws_container_ai_usage_scanner.py --regions us-east-1 --include-stopped-tasks --max-stopped-tasks-per-cluster 200 --log-lookback-hours 24

# Explicit CloudWatch time window (UTC ISO-8601)
python aws_container_ai_usage_scanner.py --regions us-east-1 --log-start 2026-06-21T00:00:00Z --log-end 2026-06-22T00:00:00Z

# Profile / assume-role
python aws_container_ai_usage_scanner.py --profile <AWS_PROFILE>
python aws_container_ai_usage_scanner.py --role-arn <ROLE_ARN> --external-id <EXTERNAL_ID>

# Custom output files
python aws_container_ai_usage_scanner.py --output-json out/container_ai_usage_report.json --output-csv out/container_ai_usage_report.csv
```

## Outputs

- JSON: detailed evidence by `region -> cluster -> task`
- CSV: one summary row per task

CSV includes:
- `has_ai_usage`
- `confidence`
- `signal_count`
- `image_package_hit_count`
- `model_file_hit_count`
- `cloud_service_hit_count`
- `runtime_hit_count`

## Confidence Calculation

Confidence is computed from two values per task:

1. `signal_count`
   - Sum of all signal group counts:
   - `image_package + model_files + cloud_services + runtime`

2. `signal_type_count`
   - Number of non-zero signal groups among:
   - `image_package`, `model_files`, `cloud_services`, `runtime`

Thresholds used by the scanner:

- `high`
  - `signal_count >= 8` OR `signal_type_count >= 4`

- `medium`
  - `signal_count >= 4` OR `signal_type_count >= 3`

- `low`
  - `signal_count >= 1`

- `none`
  - `signal_count == 0`

Notes:
- `has_ai_usage` is `true` when `signal_count > 0`.
- `--runtime-observation` currently enables runtime observation tracking in summary, but confidence thresholds themselves remain the same.

## Time Window Behavior

- If `--log-start` and `--log-end` are provided, scanner uses that exact UTC window.
- Otherwise scanner uses `--log-lookback-hours`.
- `--include-stopped-tasks` allows evidence from finished workloads.

## Troubleshooting

- Access denied on ECR/IAM APIs: scanner still runs, but image/package and role-permission enrichment may be reduced.
- No log hits: verify task log groups/streams exist and your principal has `logs:FilterLogEvents`.
- Empty region scan: verify region is enabled and clusters/tasks exist.

## ECS Test Workload

Use [container_scanner/ecs_test_workload](container_scanner/ecs_test_workload) to validate detections.

Included files:
- [container_scanner/ecs_test_workload/Dockerfile](container_scanner/ecs_test_workload/Dockerfile)
- [container_scanner/ecs_test_workload/app.py](container_scanner/ecs_test_workload/app.py)
- [container_scanner/ecs_test_workload/requirements.txt](container_scanner/ecs_test_workload/requirements.txt)
- [container_scanner/ecs_test_workload/ecs_taskdef_example.json](container_scanner/ecs_test_workload/ecs_taskdef_example.json)

## In-Container Agent Mode

For direct inside-container inventory, use:
- [ai_inventory/in_container_ai_inventory_agent.py](ai_inventory/in_container_ai_inventory_agent.py)

Or run across local Docker containers:
- [ai_inventory/run_in_container_inventory_docker.py](ai_inventory/run_in_container_inventory_docker.py)

Example:

```bash
python ai_inventory/run_in_container_inventory_docker.py --agent-path ai_inventory/in_container_ai_inventory_agent.py --output-dir ai_inventory/container_inventory_reports
```
