# AWS AI Usage Tracker

Track actual AWS AI service usage: WHO used WHAT service, WHEN, and estimated HOW MUCH.

The tool queries CloudTrail (recommended) or CloudWatch Logs and writes a CSV of AI-related API usage.

## Install

```bash
pip install boto3
```

## Credentials and Access

Credential sources supported by boto3:
- Environment variables (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, optional `AWS_SESSION_TOKEN`)
- Shared config/credentials files (`~/.aws/credentials`, `~/.aws/config`)
- Instance role credentials

Optional cross-account mode:
- Use `--role-arn`
- Use `--external-id` if trust policy requires it

## IAM Permissions

### Minimum (CloudTrail mode)
- `sts:GetCallerIdentity`
- `cloudtrail:LookupEvents`

### Minimum (CloudWatch mode)
- `sts:GetCallerIdentity`
- `logs:StartQuery`
- `logs:GetQueryResults`

### Optional (when using assumed role)
- `sts:AssumeRole` on target role ARN

Notes:
- CloudTrail mode is recommended for broad usage auditing.
- CloudWatch mode is useful when you have service log groups configured (especially Bedrock invocation logs).

## Quick Start

```powershell
# Last 24 hours, CloudTrail (recommended)
python track_ai_usage.py --source cloudtrail --days 1

# Last 7 days, Bedrock only
python track_ai_usage.py --source cloudtrail --days 7 --services bedrock

# Specific time window (UTC ISO-8601)
python track_ai_usage.py --source cloudtrail --start-time 2026-06-01T00:00:00Z --end-time 2026-06-07T23:59:59Z

# Specific regions only
python track_ai_usage.py --source cloudtrail --regions ap-south-1 us-east-1

# Cross-account via assumed role
python track_ai_usage.py --source cloudtrail --role-arn arn:aws:iam::123456789012:role/AuditRole --external-id YOUR-EXTERNAL-ID

# Save with default filename in a specific folder
python track_ai_usage.py --source cloudtrail --output-dir .\reports

# Save with custom filename in a specific folder
python track_ai_usage.py --source cloudtrail --output ai_usage_7d.csv --output-dir .\reports
```

## All Run Arguments

| Argument | Default | Description |
|---|---|---|
| `--role-arn` | empty | IAM role ARN to assume |
| `--external-id` | empty | External ID for `--role-arn` |
| `--days` | `1` | Lookback window in days (used when `--start-time` is not set) |
| `--start-time` | empty | ISO-8601 UTC start (overrides `--days`) |
| `--end-time` | now (UTC) | ISO-8601 UTC end |
| `--services` | all supported services | Space-separated list of service keys |
| `--source` | `cloudwatch` | `cloudwatch` or `cloudtrail` |
| `--regions` | `ap-south-1 us-east-1 us-west-2` | Regions to query |
| `--output` | `ai_usage.csv` | Output CSV filename/path |
| `--output-dir` | empty | Output directory; when set, CSV is saved in this folder using the `--output` filename |

Important:
- Current code default source is `cloudwatch`.
- For most environments, explicitly set `--source cloudtrail`.
- Current code default output file is `./ai_usage.csv` (current working directory).

## Output CSV

Columns:
- `timestamp`
- `principal`
- `principal_name`
- `service`
- `model_or_action`
- `request_tokens`
- `response_tokens`
- `total_tokens`
- `cost_usd`
- `region`
- `source_log`

`request_tokens/response_tokens` may be empty depending on source/service payload availability.

## Supported Services

Service keys are defined in `usage_config.py` under `SUPPORTED_SERVICES` and `CLOUDTRAIL_EVENTS`.

Core examples:
- `bedrock`
- `sagemaker`
- `comprehend`
- `translate`
- `transcribe`
- `polly`
- `kendra`
- `qbusiness`
- `rekognition`
- `textract`
- `lex`
- `personalize`
- `q`
- `qdeveloper`
- `novaact`
- plus extended AI/ML services configured in the file

## CloudTrail vs CloudWatch

| | CloudTrail | CloudWatch |
|---|---|---|
| Setup | Usually available by default | Requires relevant log groups/configuration |
| Coverage | Management events + configured data events | Depends on emitted application/service logs |
| Token detail | Often limited | Better when Bedrock invocation logging is enabled |
| Recommended | Yes (default operational choice) | Use when you need service log detail |

## Known Limitations

- CloudTrail token fields may be absent for many calls.
- Lex runtime data-plane events require explicit CloudTrail data event logging.
- `query_cloudwatch_logs` is available but CloudTrail remains the recommended audit source.
- Regional service availability and permission gaps can reduce returned rows.
- Pricing estimates use static rates from `usage_config.py` and may drift from live pricing.

## Files

```
usage_tool/
├── track_ai_usage.py
├── usage_utils.py
├── usage_config.py
├── ai_usage.csv
└── README.md
```

## Update Pricing

Edit `PRICING` in `usage_config.py` (rates are modeled as per 1M tokens for Bedrock entries).
