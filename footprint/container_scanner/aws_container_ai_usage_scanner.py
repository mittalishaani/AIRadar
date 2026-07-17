#!/usr/bin/env python3
"""
AWS Container AI Usage Scanner (ECS, non-SSM)

Detects likely AI usage in container workloads by combining four signal groups:
1) Container images and installed package indicators
2) Model file indicators
3) Cloud services used by workloads
4) Runtime observation from CloudWatch logs and ECS metadata
"""

from __future__ import annotations

import argparse
import csv
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

try:
    import boto3
    from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError
except Exception:  # pragma: no cover
    boto3 = None
    BotoCoreError = Exception
    ClientError = Exception
    NoCredentialsError = Exception


DEFAULT_MAX_TASKS_PER_CLUSTER = 200
DEFAULT_MAX_LOG_EVENTS = 80
DEFAULT_LOG_LOOKBACK_HOURS = 24

AI_KEYWORDS_RE = re.compile(
    r"\b(ai|ml|llm|genai|inference|embedding|transformer|diffusion|bert|gpt|vllm|triton|sagemaker|bedrock)\b",
    re.IGNORECASE,
)
MODEL_FILE_RE = re.compile(
    r"\.(gguf|safetensors|pt|pth|onnx|bin|ckpt|tflite|pb|h5|keras)(\b|$)",
    re.IGNORECASE,
)
AI_PACKAGE_RE = re.compile(
    r"\b(torch|tensorflow|keras|transformers|sentence-transformers|vllm|llama-cpp-python|onnxruntime|xgboost|lightgbm|catboost|scikit-learn|diffusers|peft|langchain|haystack|faiss|chromadb|openai|anthropic|cohere|huggingface-hub|tritonclient)\b",
    re.IGNORECASE,
)
MODEL_DOMAIN_RE = re.compile(
    r"(huggingface\.co|hf\.co|cdn-lfs\.huggingface\.co|modelscope\.cn|ollama\.ai)",
    re.IGNORECASE,
)

SERVICE_ACTION_PATTERNS: Dict[str, re.Pattern[str]] = {
    "bedrock": re.compile(r"^bedrock:", re.IGNORECASE),
    "sagemaker": re.compile(r"^sagemaker:", re.IGNORECASE),
    "rekognition": re.compile(r"^rekognition:", re.IGNORECASE),
    "comprehend": re.compile(r"^comprehend:", re.IGNORECASE),
    "textract": re.compile(r"^textract:", re.IGNORECASE),
    "transcribe": re.compile(r"^transcribe:", re.IGNORECASE),
    "translate": re.compile(r"^translate:", re.IGNORECASE),
    "kendra": re.compile(r"^kendra:", re.IGNORECASE),
}

CSV_FIELDNAMES = [
    "time",
    "account_id",
    "region",
    "cluster_arn",
    "task_arn",
    "launch_type",
    "container_count",
    "has_ai_usage",
    "confidence",
    "signal_count",
    "image_package_hit_count",
    "model_file_hit_count",
    "cloud_service_hit_count",
    "runtime_hit_count",
    "error",
]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Scan ECS workloads in AWS to detect AI usage signals without SSM."
    )
    parser.add_argument("--regions", nargs="+", default=[], help="Regions to scan.")
    parser.add_argument(
        "--clusters",
        nargs="+",
        default=[],
        help="Optional ECS cluster names/ARNs to scan.",
    )
    parser.add_argument("--profile", default="", help="Optional AWS profile.")
    parser.add_argument("--role-arn", default="", help="Optional role ARN to assume.")
    parser.add_argument("--external-id", default="", help="Optional external ID.")
    parser.add_argument(
        "--max-tasks-per-cluster",
        type=int,
        default=DEFAULT_MAX_TASKS_PER_CLUSTER,
        help="Maximum running tasks scanned per cluster.",
    )
    parser.add_argument(
        "--max-log-events",
        type=int,
        default=DEFAULT_MAX_LOG_EVENTS,
        help="Maximum CloudWatch log events read per container stream.",
    )
    parser.add_argument(
        "--log-lookback-hours",
        type=int,
        default=DEFAULT_LOG_LOOKBACK_HOURS,
        help="CloudWatch log lookback window in hours when --log-start/--log-end are not provided.",
    )
    parser.add_argument(
        "--log-start",
        default="",
        help="Optional CloudWatch log start timestamp in ISO-8601 UTC (e.g. 2026-06-21T00:00:00Z).",
    )
    parser.add_argument(
        "--log-end",
        default="",
        help="Optional CloudWatch log end timestamp in ISO-8601 UTC (e.g. 2026-06-22T00:00:00Z).",
    )
    parser.add_argument(
        "--include-stopped-tasks",
        action="store_true",
        help="Also scan recently stopped ECS tasks to detect finished AI processes from historical logs.",
    )
    parser.add_argument(
        "--max-stopped-tasks-per-cluster",
        type=int,
        default=100,
        help="Maximum stopped tasks scanned per cluster when --include-stopped-tasks is enabled.",
    )
    parser.add_argument(
        "--runtime-observation",
        action="store_true",
        help="Enable extra runtime weighting from log evidence.",
    )
    parser.add_argument(
        "--output-json",
        default="container_ai_usage_report.json",
        help="JSON output file.",
    )
    parser.add_argument(
        "--output-csv",
        default="container_ai_usage_report.csv",
        help="CSV output file.",
    )
    return parser.parse_args()


def build_session(profile: str = "", role_arn: str = "", external_id: str = ""):
    if boto3 is None:
        raise RuntimeError("boto3 is not installed. Run: pip install boto3")

    base = boto3.Session(profile_name=profile) if profile else boto3.Session()
    if not role_arn:
        return base

    sts = base.client("sts")
    kwargs: Dict[str, Any] = {
        "RoleArn": role_arn,
        "RoleSessionName": "AWSContainerAIUsageScanner",
    }
    if external_id:
        kwargs["ExternalId"] = external_id

    creds = sts.assume_role(**kwargs)["Credentials"]
    return boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
    )


def get_account_id(session) -> str:
    return session.client("sts").get_caller_identity().get("Account", "")


def resolve_regions(session, explicit_regions: List[str]) -> List[str]:
    if explicit_regions:
        return explicit_regions
    ec2 = session.client("ec2", region_name="us-east-1")
    resp = ec2.describe_regions(AllRegions=False)
    return sorted(r["RegionName"] for r in resp.get("Regions", []) if "RegionName" in r)


def chunked(items: List[str], size: int) -> List[List[str]]:
    return [items[i : i + size] for i in range(0, len(items), size)]


def parse_iso_utc(value: str) -> datetime:
    normalized = value.strip()
    if not normalized:
        raise ValueError("Empty datetime value")
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def resolve_log_window(args: argparse.Namespace) -> Tuple[int, int, str, str]:
    now = datetime.now(timezone.utc)
    if args.log_start:
        start_dt = parse_iso_utc(args.log_start)
    else:
        start_dt = now - timedelta(hours=max(args.log_lookback_hours, 1))

    if args.log_end:
        end_dt = parse_iso_utc(args.log_end)
    else:
        end_dt = now

    if end_dt < start_dt:
        raise ValueError("--log-end must be greater than or equal to --log-start")

    start_ms = int(start_dt.timestamp() * 1000)
    end_ms = int(end_dt.timestamp() * 1000)
    return start_ms, end_ms, start_dt.isoformat(), end_dt.isoformat()


def list_ecs_clusters(ecs) -> List[str]:
    out: List[str] = []
    paginator = ecs.get_paginator("list_clusters")
    for page in paginator.paginate():
        out.extend(page.get("clusterArns", []))
    return out


def list_tasks_by_status(ecs, cluster_arn: str, desired_status: str, max_tasks: int) -> List[str]:
    out: List[str] = []
    paginator = ecs.get_paginator("list_tasks")
    for page in paginator.paginate(cluster=cluster_arn, desiredStatus=desired_status):
        for arn in page.get("taskArns", []):
            out.append(arn)
            if len(out) >= max_tasks:
                return out
    return out


def describe_tasks(ecs, cluster_arn: str, task_arns: List[str]) -> List[Dict[str, Any]]:
    tasks: List[Dict[str, Any]] = []
    for group in chunked(task_arns, 100):
        resp = ecs.describe_tasks(cluster=cluster_arn, tasks=group)
        tasks.extend(resp.get("tasks", []))
    return tasks


def describe_task_definitions(ecs, task_def_arns: List[str]) -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    for arn in sorted(set(task_def_arns)):
        try:
            resp = ecs.describe_task_definition(taskDefinition=arn)
            out[arn] = resp.get("taskDefinition", {})
        except Exception:
            out[arn] = {}
    return out


def flatten_statements(policy_doc: Dict[str, Any]) -> List[Dict[str, Any]]:
    statements = policy_doc.get("Statement", [])
    if isinstance(statements, dict):
        return [statements]
    if isinstance(statements, list):
        return [s for s in statements if isinstance(s, dict)]
    return []


def normalize_actions(action_field: Any) -> List[str]:
    if isinstance(action_field, str):
        return [action_field]
    if isinstance(action_field, list):
        return [a for a in action_field if isinstance(a, str)]
    return []


def role_name_from_arn(role_arn: str) -> str:
    return role_arn.split("/")[-1] if "/" in role_arn else role_arn


def get_iam_actions_for_role(session, role_arn: str) -> List[str]:
    iam = session.client("iam")
    role_name = role_name_from_arn(role_arn)
    actions: Set[str] = set()

    try:
        attached = iam.list_attached_role_policies(RoleName=role_name).get("AttachedPolicies", [])
        for p in attached:
            policy_arn = p.get("PolicyArn")
            if not policy_arn:
                continue
            policy = iam.get_policy(PolicyArn=policy_arn).get("Policy", {})
            version_id = policy.get("DefaultVersionId")
            if not version_id:
                continue
            version = iam.get_policy_version(PolicyArn=policy_arn, VersionId=version_id)
            doc = version.get("PolicyVersion", {}).get("Document", {})
            for stmt in flatten_statements(doc):
                for action in normalize_actions(stmt.get("Action")):
                    actions.add(action)
    except Exception:
        pass

    try:
        names = iam.list_role_policies(RoleName=role_name).get("PolicyNames", [])
        for name in names:
            doc = iam.get_role_policy(RoleName=role_name, PolicyName=name).get("PolicyDocument", {})
            for stmt in flatten_statements(doc):
                for action in normalize_actions(stmt.get("Action")):
                    actions.add(action)
    except Exception:
        pass

    return sorted(actions)


def detect_cloud_services_from_actions(actions: List[str]) -> List[str]:
    matched: Set[str] = set()
    for action in actions:
        for name, pattern in SERVICE_ACTION_PATTERNS.items():
            if pattern.search(action):
                matched.add(name)
    return sorted(matched)


def parse_ecr_image(image: str) -> Optional[Tuple[str, str, str]]:
    match = re.match(r"^[0-9]{12}\.dkr\.ecr\.([a-z0-9-]+)\.amazonaws\.com\/(.+)$", image)
    if not match:
        return None

    region = match.group(1)
    repo_ref = match.group(2)
    if "@" in repo_ref:
        repo, digest = repo_ref.split("@", 1)
        return region, repo, f"digest:{digest}"
    if ":" in repo_ref:
        repo, tag = repo_ref.rsplit(":", 1)
        return region, repo, f"tag:{tag}"
    return region, repo_ref, "tag:latest"


def image_package_signals_from_ecr(session, image: str) -> Dict[str, Any]:
    out = {
        "image": image,
        "scan_supported": False,
        "scan_status": "unknown",
        "ai_package_hits": [],
        "errors": [],
    }

    parsed = parse_ecr_image(image)
    if not parsed:
        return out

    region, repo, ref = parsed
    ecr = session.client("ecr", region_name=region)
    image_id = {"imageDigest": ref.split(":", 1)[1]} if ref.startswith("digest:") else {"imageTag": ref.split(":", 1)[1]}

    try:
        out["scan_supported"] = True
        detail = ecr.describe_images(repositoryName=repo, imageIds=[image_id])["imageDetails"][0]
        status = (detail.get("imageScanStatus") or {}).get("status")
        if status:
            out["scan_status"] = status

        if status in {"COMPLETE", "ACTIVE", "SCAN_ELIGIBILITY_EXPIRED", "FINDINGS_UNAVAILABLE"}:
            scan = ecr.describe_image_scan_findings(repositoryName=repo, imageId=image_id, maxResults=100)
            findings = scan.get("imageScanFindings", {}).get("findings", [])
            hits: Set[str] = set()
            for finding in findings:
                vuln_pkgs = finding.get("packageVulnerabilityDetails", {}).get("vulnerablePackages", [])
                for pkg in vuln_pkgs:
                    name = pkg.get("name", "")
                    if name and AI_PACKAGE_RE.search(name):
                        hits.add(name)
            out["ai_package_hits"] = sorted(hits)
    except Exception as exc:
        out["errors"].append(str(exc))

    return out


def detect_keywords(texts: List[str], pattern: re.Pattern[str], max_hits: int = 30) -> List[str]:
    hits: List[str] = []
    for text in texts:
        if not text:
            continue
        if pattern.search(text):
            hits.append(text[:300])
            if len(hits) >= max_hits:
                break
    return hits


def extract_task_text_signals(task_def: Dict[str, Any]) -> Dict[str, List[str]]:
    image_hits: List[str] = []
    package_hits: List[str] = []
    model_hits: List[str] = []
    cloud_hits: List[str] = []

    for c in task_def.get("containerDefinitions", []):
        image = c.get("image", "")
        command = " ".join(c.get("command", []) or [])
        entry = " ".join(c.get("entryPoint", []) or [])
        env_items = c.get("environment", []) or []

        if AI_KEYWORDS_RE.search(image):
            image_hits.append(image)

        for fragment in [command, entry, image]:
            if AI_PACKAGE_RE.search(fragment):
                package_hits.append(fragment[:300])
            if MODEL_FILE_RE.search(fragment):
                model_hits.append(fragment[:300])
            if MODEL_DOMAIN_RE.search(fragment):
                cloud_hits.append(fragment[:300])

        for env in env_items:
            key = env.get("name", "")
            value = env.get("value", "")
            pair = f"{key}={value}"
            if AI_KEYWORDS_RE.search(key) or AI_KEYWORDS_RE.search(value):
                image_hits.append(pair[:300])
            if AI_PACKAGE_RE.search(pair):
                package_hits.append(pair[:300])
            if MODEL_FILE_RE.search(pair):
                model_hits.append(pair[:300])
            if MODEL_DOMAIN_RE.search(pair):
                cloud_hits.append(pair[:300])

        if c.get("logConfiguration", {}).get("logDriver") == "awslogs":
            group = c.get("logConfiguration", {}).get("options", {}).get("awslogs-group", "")
            if group:
                cloud_hits.append(f"awslogs:{group}")

    return {
        "image_hits": image_hits[:40],
        "package_hits": package_hits[:40],
        "model_hits": model_hits[:40],
        "cloud_hits": cloud_hits[:40],
    }


def cloudwatch_runtime_log_signals(
    logs_client,
    task: Dict[str, Any],
    task_def: Dict[str, Any],
    max_events: int,
    start_time_ms: int,
    end_time_ms: int,
) -> Dict[str, List[str]]:
    out = {
        "runtime_ai_hits": [],
        "runtime_model_hits": [],
        "runtime_cloud_hits": [],
        "errors": [],
    }

    task_id = task.get("taskArn", "").split("/")[-1]
    for c in task_def.get("containerDefinitions", []):
        log_cfg = c.get("logConfiguration", {})
        if log_cfg.get("logDriver") != "awslogs":
            continue
        opts = log_cfg.get("options", {})
        group = opts.get("awslogs-group", "")
        prefix = opts.get("awslogs-stream-prefix", "")
        cname = c.get("name", "")
        if not group or not prefix:
            continue

        stream = f"{prefix}/{cname}/{task_id}"
        try:
            resp = logs_client.filter_log_events(
                logGroupName=group,
                logStreamNamePrefix=stream,
                startTime=start_time_ms,
                endTime=end_time_ms,
                limit=max_events,
            )
            messages = [e.get("message", "") for e in resp.get("events", [])]
            out["runtime_ai_hits"].extend(detect_keywords(messages, AI_KEYWORDS_RE, 20))
            out["runtime_model_hits"].extend(detect_keywords(messages, MODEL_FILE_RE, 20))
            out["runtime_cloud_hits"].extend(detect_keywords(messages, MODEL_DOMAIN_RE, 20))
        except Exception as exc:
            out["errors"].append(f"{group}:{stream}: {exc}")

    out["runtime_ai_hits"] = out["runtime_ai_hits"][:30]
    out["runtime_model_hits"] = out["runtime_model_hits"][:30]
    out["runtime_cloud_hits"] = out["runtime_cloud_hits"][:30]
    out["errors"] = out["errors"][:10]
    return out


def confidence_from_counts(total_signals: int, signal_types: int) -> str:
    if total_signals >= 8 or signal_types >= 4:
        return "high"
    if total_signals >= 4 or signal_types >= 3:
        return "medium"
    if total_signals >= 1:
        return "low"
    return "none"


def safe_int(value: Any) -> int:
    try:
        return int(value)
    except Exception:
        return 0


def run_scan(args: argparse.Namespace) -> Dict[str, Any]:
    session = build_session(args.profile, args.role_arn, args.external_id)
    account_id = get_account_id(session)
    regions = resolve_regions(session, args.regions)
    log_start_ms, log_end_ms, log_start_iso, log_end_iso = resolve_log_window(args)

    report: Dict[str, Any] = {
        "scan_time": utc_now_iso(),
        "account_id": account_id,
        "regions": regions,
        "runtime_observation_enabled": bool(args.runtime_observation),
        "include_stopped_tasks": bool(args.include_stopped_tasks),
        "log_window": {
            "start": log_start_iso,
            "end": log_end_iso,
        },
        "clusters": [],
        "summary": {
            "cluster_count": 0,
            "task_count": 0,
            "stopped_task_count": 0,
            "task_with_ai_usage": 0,
            "runtime_tasks_observed": 0,
        },
    }

    for region in regions:
        region_entry: Dict[str, Any] = {"region": region, "clusters": [], "error": ""}
        try:
            ecs = session.client("ecs", region_name=region)
            logs = session.client("logs", region_name=region)

            all_clusters = list_ecs_clusters(ecs)
            if args.clusters:
                filters = set(args.clusters)
                clusters = [c for c in all_clusters if c in filters or c.split("/")[-1] in filters]
            else:
                clusters = all_clusters

            for cluster_arn in clusters:
                cluster_entry: Dict[str, Any] = {"cluster_arn": cluster_arn, "tasks": [], "error": ""}
                running_task_arns = list_tasks_by_status(
                    ecs, cluster_arn, "RUNNING", args.max_tasks_per_cluster
                )
                stopped_task_arns: List[str] = []
                if args.include_stopped_tasks:
                    stopped_task_arns = list_tasks_by_status(
                        ecs,
                        cluster_arn,
                        "STOPPED",
                        max(args.max_stopped_tasks_per_cluster, 0),
                    )

                task_arns = running_task_arns + [
                    t for t in stopped_task_arns if t not in set(running_task_arns)
                ]
                if not task_arns:
                    region_entry["clusters"].append(cluster_entry)
                    continue

                tasks = describe_tasks(ecs, cluster_arn, task_arns)
                task_def_arns = [t.get("taskDefinitionArn", "") for t in tasks if t.get("taskDefinitionArn")]
                task_defs = describe_task_definitions(ecs, task_def_arns)
                iam_actions_cache: Dict[str, List[str]] = {}

                for task in tasks:
                    task_arn = task.get("taskArn", "")
                    task_def_arn = task.get("taskDefinitionArn", "")
                    task_def = task_defs.get(task_def_arn, {})

                    text_signals = extract_task_text_signals(task_def)

                    ecr_hits: List[str] = []
                    ecr_scans: List[Dict[str, Any]] = []
                    for c in task_def.get("containerDefinitions", []):
                        image = c.get("image", "")
                        if not image:
                            continue
                        ecr_scan = image_package_signals_from_ecr(session, image)
                        ecr_scans.append(ecr_scan)
                        ecr_hits.extend(ecr_scan.get("ai_package_hits", []))

                    log_signals = cloudwatch_runtime_log_signals(
                        logs,
                        task,
                        task_def,
                        args.max_log_events,
                        log_start_ms,
                        log_end_ms,
                    )

                    task_role_arn = task_def.get("taskRoleArn", "")
                    role_actions: List[str] = []
                    if task_role_arn:
                        if task_role_arn not in iam_actions_cache:
                            iam_actions_cache[task_role_arn] = get_iam_actions_for_role(session, task_role_arn)
                        role_actions = iam_actions_cache[task_role_arn]
                    cloud_services = detect_cloud_services_from_actions(role_actions)

                    signal_groups = {
                        "image_package": len(text_signals["image_hits"]) + len(text_signals["package_hits"]) + len(ecr_hits),
                        "model_files": len(text_signals["model_hits"]) + len(log_signals["runtime_model_hits"]),
                        "cloud_services": len(text_signals["cloud_hits"]) + len(log_signals["runtime_cloud_hits"]) + len(cloud_services),
                        "runtime": len(log_signals["runtime_ai_hits"]),
                    }

                    signal_count = sum(signal_groups.values())
                    signal_types = sum(1 for v in signal_groups.values() if v > 0)
                    if args.runtime_observation and (
                        log_signals["runtime_ai_hits"] or log_signals["runtime_model_hits"] or log_signals["runtime_cloud_hits"]
                    ):
                        report["summary"]["runtime_tasks_observed"] += 1

                    has_ai_usage = signal_count > 0
                    confidence = confidence_from_counts(signal_count, signal_types)

                    task_entry = {
                        "task_arn": task_arn,
                        "launch_type": task.get("launchType", ""),
                        "task_definition_arn": task_def_arn,
                        "container_count": len(task_def.get("containerDefinitions", [])),
                        "has_ai_usage": has_ai_usage,
                        "confidence": confidence,
                        "signal_count": signal_count,
                        "signal_type_count": signal_types,
                        "signal_groups": signal_groups,
                        "cloud_services": cloud_services,
                        "signals": {
                            "text_image_hits": text_signals["image_hits"],
                            "text_package_hits": text_signals["package_hits"],
                            "text_model_hits": text_signals["model_hits"],
                            "text_cloud_hits": text_signals["cloud_hits"],
                            "ecr_ai_package_hits": sorted(set(ecr_hits))[:100],
                            "log_runtime_ai_hits": log_signals["runtime_ai_hits"],
                            "log_runtime_model_hits": log_signals["runtime_model_hits"],
                            "log_runtime_cloud_hits": log_signals["runtime_cloud_hits"],
                        },
                        "ecr_scans": ecr_scans,
                        "runtime_log_errors": log_signals["errors"],
                    }
                    cluster_entry["tasks"].append(task_entry)

                    report["summary"]["task_count"] += 1
                    if task.get("lastStatus") == "STOPPED":
                        report["summary"]["stopped_task_count"] += 1
                    if has_ai_usage:
                        report["summary"]["task_with_ai_usage"] += 1

                region_entry["clusters"].append(cluster_entry)
                report["summary"]["cluster_count"] += 1

        except Exception as exc:
            region_entry["error"] = str(exc)

        report["clusters"].append(region_entry)

    return report


def build_csv_rows(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    scan_time = report.get("scan_time", utc_now_iso())
    account_id = report.get("account_id", "")

    for region_entry in report.get("clusters", []):
        region = region_entry.get("region", "")
        for cluster in region_entry.get("clusters", []):
            cluster_arn = cluster.get("cluster_arn", "")
            for task in cluster.get("tasks", []):
                sig = task.get("signal_groups", {})
                rows.append(
                    {
                        "time": scan_time,
                        "account_id": account_id,
                        "region": region,
                        "cluster_arn": cluster_arn,
                        "task_arn": task.get("task_arn", ""),
                        "launch_type": task.get("launch_type", ""),
                        "container_count": task.get("container_count", 0),
                        "has_ai_usage": task.get("has_ai_usage", False),
                        "confidence": task.get("confidence", "none"),
                        "signal_count": task.get("signal_count", 0),
                        "image_package_hit_count": safe_int(sig.get("image_package", 0)),
                        "model_file_hit_count": safe_int(sig.get("model_files", 0)),
                        "cloud_service_hit_count": safe_int(sig.get("cloud_services", 0)),
                        "runtime_hit_count": safe_int(sig.get("runtime", 0)),
                        "error": "",
                    }
                )
    return rows


def write_json(path: str, payload: Dict[str, Any]) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def write_csv(path: str, rows: List[Dict[str, Any]]) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_FIELDNAMES)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def main() -> int:
    args = parse_args()
    try:
        report = run_scan(args)
        rows = build_csv_rows(report)
        write_json(args.output_json, report)
        write_csv(args.output_csv, rows)

        summary = report.get("summary", {})
        print(
            json.dumps(
                {
                    "scan_time": report.get("scan_time"),
                    "regions": report.get("regions", []),
                    "cluster_count": summary.get("cluster_count", 0),
                    "task_count": summary.get("task_count", 0),
                    "stopped_task_count": summary.get("stopped_task_count", 0),
                    "task_with_ai_usage": summary.get("task_with_ai_usage", 0),
                    "runtime_tasks_observed": summary.get("runtime_tasks_observed", 0),
                    "log_window_start": report.get("log_window", {}).get("start", ""),
                    "log_window_end": report.get("log_window", {}).get("end", ""),
                    "output_json": args.output_json,
                    "output_csv": args.output_csv,
                },
                indent=2,
            )
        )
        return 0
    except NoCredentialsError:
        print(json.dumps({"error": "No AWS credentials found."}, indent=2))
        return 2
    except (BotoCoreError, ClientError) as exc:
        print(json.dumps({"error": f"AWS API error: {exc}"}, indent=2))
        return 2
    except Exception as exc:
        print(json.dumps({"error": str(exc)}, indent=2))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
