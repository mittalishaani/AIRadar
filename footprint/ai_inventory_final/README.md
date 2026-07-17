# AI Inventory Final

Runtime sidecar inventory tool for ECS tasks. It detects AI workload signals from running containers and writes reports to S3.

This folder contains:
- `inventory_sidecar_agent.py`: sidecar runtime scanner.
- `orgwide_sidecar_inventory_deployer.py`: deploy/update sidecar across ECS services.
- `pull_all_reports.py`: download latest report per ECS service from S3.
- `sidecar.Dockerfile`: sidecar image build.

## Quick Start

1. Build and push sidecar image to ECR.
2. Deploy sidecar org-wide with desired scoring mode.
3. Pull one latest report per service into `reports/`.

## 1) Build and Push Image

From `ai_inventory_final`:

Replace these placeholders before running commands:
- `<AWS_REGION>` (example: `us-east-1`)
- `<AWS_ACCOUNT_ID>`
- `<ECR_REPO_NAME>` (example: `ai-inventory-final`)
- `<IMAGE_TAG>` (example: `20260707-fix1`)
- `<S3_BUCKET_NAME>`
- `<S3_PREFIX>` (example: `ai-inventory`)
- `<TASK_ROLE_ARN>` (IAM role with S3 write access)

```powershell
# Login to ECR (boto3-based token, no AWS CLI required)
$pw = python -c "import boto3,base64; t=boto3.client('ecr',region_name='<AWS_REGION>').get_authorization_token()['authorizationData'][0]['authorizationToken']; print(base64.b64decode(t).decode().split(':',1)[1])"
docker login --username AWS --password $pw <AWS_ACCOUNT_ID>.dkr.ecr.<AWS_REGION>.amazonaws.com

# Create repo once (if needed)
python -c "import boto3, botocore; ecr=boto3.client('ecr', region_name='<AWS_REGION>'); repo='<ECR_REPO_NAME>';
try: ecr.create_repository(repositoryName=repo, imageScanningConfiguration={'scanOnPush':True}); print('CREATED', repo)
except botocore.exceptions.ClientError as ex: print('EXISTS' if ex.response.get('Error',{}).get('Code')=='RepositoryAlreadyExistsException' else ex)"

# Build and push immutable tag
docker build --no-cache -f .\sidecar.Dockerfile -t <AWS_ACCOUNT_ID>.dkr.ecr.<AWS_REGION>.amazonaws.com/<ECR_REPO_NAME>:<IMAGE_TAG> .
docker push <AWS_ACCOUNT_ID>.dkr.ecr.<AWS_REGION>.amazonaws.com/<ECR_REPO_NAME>:<IMAGE_TAG>

# Optional: also publish latest
docker tag <AWS_ACCOUNT_ID>.dkr.ecr.<AWS_REGION>.amazonaws.com/<ECR_REPO_NAME>:<IMAGE_TAG> <AWS_ACCOUNT_ID>.dkr.ecr.<AWS_REGION>.amazonaws.com/<ECR_REPO_NAME>:latest
docker push <AWS_ACCOUNT_ID>.dkr.ecr.<AWS_REGION>.amazonaws.com/<ECR_REPO_NAME>:latest
```

Important:
- `docker push` does not create ECR repositories. Create repo first.
- Prefer immutable tags in deployments to avoid rollback/surprise drift.

## 2) Deploy Sidecar Org-Wide

Example apply run:

```powershell
python .\orgwide_sidecar_inventory_deployer.py \
  --regions us-east-1 us-west-2 \
  --accounts <AWS_ACCOUNT_ID> \
  --sidecar-image <AWS_ACCOUNT_ID>.dkr.ecr.<AWS_REGION>.amazonaws.com/<ECR_REPO_NAME>:<IMAGE_TAG> \
  --report-s3-bucket <S3_BUCKET_NAME> \
  --report-s3-prefix <S3_PREFIX> \
  --task-role-arn <TASK_ROLE_ARN> \
  --scoring-mode full \
  --interval-seconds 31536000 \
  --output-json .\deploy_apply_final_only.json
```

Dry run:

```powershell
python .\orgwide_sidecar_inventory_deployer.py \
  --regions us-east-1 us-west-2 \
  --accounts <AWS_ACCOUNT_ID> \
  --sidecar-image <AWS_ACCOUNT_ID>.dkr.ecr.<AWS_REGION>.amazonaws.com/<ECR_REPO_NAME>:<IMAGE_TAG> \
  --report-s3-bucket <S3_BUCKET_NAME> \
  --report-s3-prefix <S3_PREFIX> \
  --task-role-arn <TASK_ROLE_ARN> \
  --scoring-mode full \
  --interval-seconds 31536000 \
  --dry-run \
  --output-json .\deploy_dryrun_final.json
```

How to read deploy summary:
- `updated_existing_sidecar`: existing sidecars were replaced/updated.
- `updated`: sidecar added where absent.
- `already_present`: no change needed.
- `errors`: failed updates.

### Deployer Arguments

All supported arguments for `orgwide_sidecar_inventory_deployer.py`:

| Argument | Required | Default | Notes |
| --- | --- | --- | --- |
| `--regions` | Yes | none | One or more AWS regions to process. |
| `--sidecar-image` | Yes | none | Full sidecar image URI in ECR. |
| `--role-name` | No | `OrganizationAccountAccessRole` | Member account role to assume. |
| `--accounts` | No | empty list | Explicit AWS account IDs to process. |
| `--profile` | No | empty string | AWS profile for the management account session. |
| `--external-id` | No | empty string | External ID used when assuming the member account role. |
| `--org-scan` | No | `false` | Discover member accounts through AWS Organizations. |
| `--cluster-filter` | No | empty string | Only process clusters whose ARN or name contains this substring. |
| `--service-filter` | No | empty string | Only process ECS services whose name contains this substring. |
| `--sidecar-name` | No | `ai-inventory-sidecar` | Injected sidecar container name. |
| `--report-s3-bucket` | No | empty string | S3 bucket for uploaded sidecar reports. |
| `--report-s3-prefix` | No | `ai-inventory` | S3 key prefix for uploaded reports. |
| `--interval-seconds` | No | `300` | Sidecar inventory interval in seconds. |
| `--scoring-mode` | No | `full` | Allowed values: `full`, `strict_process_and_model_files`. |
| `--task-role-arn` | No | empty string | Override `taskRoleArn` on registered task definitions. |
| `--enable-pid-sharing` | No | `true` | Forces `pidMode=task` so the sidecar can inspect sibling container processes. |
| `--no-enable-pid-sharing` | No | `false` | Disables PID sharing override. This is the inverse form of `--enable-pid-sharing`. |
| `--dry-run` | No | `false` | Plan only; do not update ECS services. |
| `--output-json` | No | `orgwide_sidecar_deploy_report.json` | Output report path. |

Behavior notes:
- If neither `--accounts` nor `--org-scan` is provided, the deployer targets only the current management account.
- `--accounts` and `--org-scan` are optional, but one of them is usually needed for true multi-account deployment.
- `--enable-pid-sharing` uses Python's boolean optional form, so both `--enable-pid-sharing` and `--no-enable-pid-sharing` are valid.

## Scoring Modes

Set with `--scoring-mode` or `AI_INVENTORY_SCORING_MODE`:
- `full`: process, packages, files, env, network, container hints.
- `strict_process_and_model_files`: process + model files only.

## One-Shot Behavior Note

This deployer variant does not expose a `--sidecar-run-once` flag.

Recommended approximation for one immediate scan and no practical repeats:
- set a large interval, for example `--interval-seconds 31536000`.

If you require hard process exit after one run, use the alternate deployer variant that injects container `command` with `--once`.

## 3) Pull Latest Reports Per Service

Download latest report per service into `reports/`:

```powershell
python .\pull_all_reports.py --bucket <S3_BUCKET_NAME> --prefix <S3_PREFIX>/
```

Recommended for large buckets:

```powershell
python .\pull_all_reports.py --bucket <S3_BUCKET_NAME> --prefix <S3_PREFIX>/ --since-hours 6 --max-read 200
```

Options:
- `--region`: S3 client region (default `us-east-1`).
- `--output-dir`: output folder (default `./reports`).
- `--since-hours`: only consider recent objects (default `24`).
- `--max-read`: cap newest objects downloaded/parsed (default `500`).
- `--include-unknown`: include reports missing `metadata.task.Cluster` or `metadata.task.ServiceName`.

By default, unknown/incomplete reports are skipped to avoid extra stale files.

## Interpreting Report Signals

In each report `summary.signal_groups`:
- `process`: runtime process hits (strong runtime evidence).
- `network`: active network hits (strong runtime evidence).
- `files`: model file evidence.
- `packages`: AI package evidence.
- `env`: environment variable hints.
- `containers`: metadata/name/image label hints.

Container signals are heuristic metadata hints, not direct proof of model execution.

## Confidence Calculation

Confidence is derived from:
- `signal_count`: sum of all counts in `summary.signal_groups`
- `signal_type_count`: number of non-zero groups in `summary.signal_groups`

### strict_process_and_model_files mode

Groups used:
- `process`
- `files`

Thresholds:
- `high`: `signal_count >= 20` OR `signal_type_count >= 2`
- `medium`: `signal_count >= 8`
- `low`: `signal_count > 0`
- `none`: `signal_count == 0`

### full mode

Groups used:
- `process`
- `packages`
- `files`
- `env`
- `network`
- `containers`

Thresholds:
- `high`: `signal_count >= 20` OR `signal_type_count >= 4`
- `medium`: `signal_count >= 8` OR `signal_type_count >= 3`
- `low`: `signal_count > 0`
- `none`: `signal_count == 0`

Notes:
- `has_ai_related_content` is `true` when `signal_count > 0`.
- In `full` mode, `containers` can raise confidence via metadata hints; treat runtime groups (`process`, `network`, `files`) as stronger evidence.

## IAM Requirements

### ECS Task Role (sidecar runtime)
- `s3:PutObject`
- `s3:AbortMultipartUpload`

Resource:
- `arn:aws:s3:::<bucket>/<prefix>/*`

If bucket uses KMS encryption:
- `kms:Encrypt`
- `kms:GenerateDataKey`

### Deployer Identity
- `ecs:ListClusters`
- `ecs:ListServices`
- `ecs:DescribeServices`
- `ecs:DescribeTaskDefinition`
- `ecs:RegisterTaskDefinition`
- `ecs:UpdateService`
- `iam:PassRole`

## Troubleshooting

### Service rolled back to old task definition
Common cause: image pull failure (`CannotPullContainerError`, tag not found).

Checks:
- Verify image exists in ECR and tag is pushed.
- Prefer immutable tag in deploy command.
- Inspect ECS service events and deployment rollout state.

### Report looks empty or missing metadata
Likely causes:
- Old sidecar image still running.
- Runtime tools missing in older image (`ps: not found`).
- Task role lacks S3 upload permission.

Fix:
- Redeploy with known good immutable image tag.
- Confirm task role and sidecar image in active task definition.

