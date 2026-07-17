# EC2 Container AI Usage Scanner

This tool scans AWS EC2 instances for signs of AI/ML workload usage inside containers and host processes.

It checks for:
- Processes loading model files (`.gguf`, `.safetensors`, `.pt`, `.onnx`, etc.)
- ML library usage in process arguments (`torch`, `tensorflow`, `transformers`, `vllm`, etc.)
- Model-serving processes (`vllm`, `ollama`, `tritonserver`, `sglang`, `llama.cpp`, etc.)
- Network connections that map to known model repo domains (for example `huggingface.co`)
- Persistent model download evidence in cache paths (for example Hugging Face cache and Ollama model dirs)
- Shell history evidence of model download commands (`snapshot_download`, `hf_hub_download`, `from_pretrained`, `ollama pull`)
- Lightweight model-file validation (for example safetensors header plausibility)
- Correlated multi-signal detection to reduce extension-only false positives

## How It Works

1. Enumerates running EC2 instances in selected regions.
2. Finds instances that are online in AWS Systems Manager (SSM).
3. Runs an on-instance inspection script using `AWS-RunShellScript`.
4. Produces:
   - JSON report with full evidence per instance
   - CSV summary for quick filtering

## Requirements

- Python 3.8+
- `boto3`
- AWS credentials configured (`AWS_PROFILE`, env vars, or instance role)
- Target EC2 instances must be:
  - SSM managed
  - SSM Agent running
  - `PingStatus=Online`

## Access Model and Credentials

This scanner uses the following AWS API flow:

1. `sts:GetCallerIdentity`
2. Optional `sts:AssumeRole` (if `--role-arn` is provided)
3. `ec2:DescribeRegions`
4. `ec2:DescribeInstances`
5. `ssm:DescribeInstanceInformation`
6. `ssm:SendCommand` (document: `AWS-RunShellScript`)
7. `ssm:GetCommandInvocation`

Credential sources supported by boto3 (in usual order):

- Environment variables (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`)
- Shared credentials/config files (`~/.aws/credentials`, `~/.aws/config`)
- `--profile` selected profile
- Instance role credentials (if scanner runs on EC2)

If using `--role-arn`, the base credentials must be allowed to assume that role.

## IAM Permissions

### Scanner principal permissions (same-account scan)

Minimum required actions:

- `sts:GetCallerIdentity`
- `ec2:DescribeRegions`
- `ec2:DescribeInstances`
- `ssm:DescribeInstanceInformation`
- `ssm:SendCommand`
- `ssm:GetCommandInvocation`

Example policy (tighten Region/instance/document resources for production):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "sts:GetCallerIdentity",
        "ec2:DescribeRegions",
        "ec2:DescribeInstances",
        "ssm:DescribeInstanceInformation",
        "ssm:GetCommandInvocation"
      ],
      "Resource": "*"
    },
    {
      "Effect": "Allow",
      "Action": "ssm:SendCommand",
      "Resource": [
        "arn:aws:ssm:*:*:document/AWS-RunShellScript",
        "arn:aws:ec2:*:*:instance/*"
      ]
    }
  ]
}
```

### Cross-account scanning permissions

If you use `--role-arn`:

1. Caller identity needs:
   - `sts:AssumeRole` on target role
2. Target role needs scanner permissions listed above
3. Target role trust policy must trust caller principal
4. If required by your org, use `--external-id` and enforce it in trust policy

Example caller policy:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "sts:AssumeRole",
      "Resource": "arn:aws:iam::123456789012:role/SecurityAuditRole"
    }
  ]
}
```

Example trust policy on target role:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "AWS": "arn:aws:iam::111111111111:role/YourScannerRole"
      },
      "Action": "sts:AssumeRole",
      "Condition": {
        "StringEquals": {
          "sts:ExternalId": "YOUR-EXTERNAL-ID"
        }
      }
    }
  ]
}
```

### IAM Permissions (scanner identity)

- `ec2:DescribeRegions`
- `ec2:DescribeInstances`
- `ssm:DescribeInstanceInformation`
- `ssm:SendCommand`
- `ssm:GetCommandInvocation`

Also required:
- `sts:GetCallerIdentity`

If scanning via assumed role:
- `sts:AssumeRole` (on target role ARN)

### IAM Permissions (instance role)

- Typical SSM managed instance permissions (for example `AmazonSSMManagedInstanceCore`)

Notes:
- Instance role does not need EC2/SSM control-plane permissions used by the scanner.
- Instance must allow SSM Run Command execution and be online in SSM.

## Install

```bash
pip install boto3
```

## Quick Credential Checks

```bash
# Show active caller identity
python -c "import boto3; print(boto3.client('sts').get_caller_identity())"

# Verify a profile
python ec2_container_ai_usage_scanner.py --profile myprofile --regions us-east-1

# Verify assume-role path
python ec2_container_ai_usage_scanner.py \
  --role-arn arn:aws:iam::123456789012:role/SecurityAuditRole \
  --external-id YOUR-EXTERNAL-ID \
  --regions us-east-1
```

## Usage

From this directory:

```bash
python ec2_container_ai_usage_scanner.py
```

Common options:

```bash
# Specific regions
python ec2_container_ai_usage_scanner.py --regions us-east-1 us-west-2

# Specific instances
python ec2_container_ai_usage_scanner.py --instance-ids i-0123456789abcdef0 i-0abcdef1234567890

# Filter by Name tag substring
python ec2_container_ai_usage_scanner.py --name-contains inference

# Assume role
python ec2_container_ai_usage_scanner.py \
  --role-arn arn:aws:iam::123456789012:role/SecurityAuditRole \
  --external-id YOUR-EXTERNAL-ID

# Custom output files
python ec2_container_ai_usage_scanner.py \
  --output-json out/ec2_ai_usage.json \
  --output-csv out/ec2_ai_usage.csv
```

## All CLI Options

- --regions REGION [REGION ...]
  - Regions to scan. If omitted, scans all enabled account regions.

- --instance-ids INSTANCE_ID [INSTANCE_ID ...]
  - Optional explicit EC2 instance IDs to scan.

- --name-contains TEXT
  - Optional case-insensitive substring filter for EC2 Name tag.

- --profile PROFILE
  - Optional local AWS profile name used to create the base session.

- --role-arn ARN
  - Optional role to assume before scanning.

- --external-id ID
  - Optional external ID used with --role-arn.

- --timeout-seconds N
  - Per-instance SSM command timeout in seconds. Default is 120.

- --output-json PATH
  - JSON report output path. Default is ec2_container_ai_usage_report.json.

- --output-csv PATH
  - CSV report output path. Default is ec2_container_ai_usage_report.csv.

### Full Example

```bash
python ec2_container_ai_usage_scanner.py \
  --regions us-east-1 us-west-2 \
  --instance-ids i-0123456789abcdef0 i-0abcdef1234567890 \
  --name-contains inference \
  --profile default \
  --role-arn arn:aws:iam::123456789012:role/SecurityAuditRole \
  --external-id YOUR-EXTERNAL-ID \
  --timeout-seconds 180 \
  --output-json out/ec2_ai_usage.json \
  --output-csv out/ec2_ai_usage.csv
```

## Output

- JSON: detailed per-instance evidence under `instances[].report`
- CSV: one row per instance with indicator counts and scan status

Key CSV fields:
- `has_ai_usage`
- `confidence` (`none`, `low`, `medium`, `high`)
- `serving_process_count`
- `ml_import_process_count`
- `model_file_process_count`
- `validated_model_file_count`
- `container_process_hit_count`
- `network_match_count`
- `model_cache_hit_count`
- `download_history_hit_count`
- `scan_status` (`ok`, `skipped`, `error`)

Additional JSON fields in `instances[].report`:
- `signal_type_count`
- `signal_types`
- `validated_model_file_hits`

## Confidence and Usage Calculation

The scanner computes two related outputs:

1. `has_ai_usage` (boolean)
2. `confidence` (`none`, `low`, `medium`, `high`)

### `has_ai_usage` rules

`has_ai_usage=true` when any of these are true:

- At least one serving-process hit exists.
- At least one validated model file hit exists, and at least one corroborating signal exists from:
  - ML import process hits
  - network model-repo hits
  - container process hits
  - model cache hits
  - download history hits
  - domain-argument hits
- At least 2 distinct signal types are present (`signal_type_count >= 2`).

Otherwise `has_ai_usage=false`.

### `confidence` rules

- `high`:
  - any serving-process hit, or
  - any model-file-process hit, or
  - any container-process hit
- `medium`:
  - any ML import process hit, or
  - any network model-repo hit, or
  - any model-cache hit
- `low`:
  - no high/medium condition matched, but `indicator_count > 0`
- `none`:
  - `indicator_count == 0`

`indicator_count` is the total number of matched indicators across process, model-file, network, cache, container, and history/domain-arg evidence.

## Notes and Limitations

- Network-domain matching is heuristic and only catches active connections during scan time.
- Hugging Face downloads that already completed are better detected by cache and history indicators.
- Some process details require elevated host permissions (for example for complete `lsof` visibility).
- If a host is not SSM online, it is reported as skipped.
