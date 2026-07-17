#!/usr/bin/env python3
"""
Scan EC2 instances for AI usage inside containers and host processes.

Detection signals:
- Process command lines referencing model files (.gguf, .safetensors, .pt, .onnx, etc.)
- Program imports/usages of ML libraries (torch, tensorflow, transformers, vllm, etc.)
- Model-serving processes (vllm, ollama, tritonserver, TGI, llama.cpp, etc.)
- Network connections that match resolved model-repository domains (e.g. huggingface)

Execution model:
- Enumerates running EC2 instances in selected regions.
- Uses AWS Systems Manager Run Command to execute lightweight inspection script
  on each SSM-managed online instance.
- Writes JSON + CSV reports with per-instance evidence and confidence.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    import boto3
    from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError
except Exception:  # pragma: no cover
    boto3 = None
    BotoCoreError = Exception
    ClientError = Exception
    NoCredentialsError = Exception


DEFAULT_TIMEOUT_SECONDS = 120
DEFAULT_POLL_SECONDS = 3
DEFAULT_MAX_ATTEMPTS = 80

NOISY_SYSTEM_PATH_PREFIXES = (
    "/usr/lib/modules/",
    "/usr/lib/udev/",
)

CSV_FIELDNAMES = [
    "time",
    "account_id",
    "region",
    "instance_id",
    "instance_name",
    "private_ip",
    "public_ip",
    "state",
    "ssm_online",
    "scan_status",
    "has_ai_usage",
    "confidence",
    "indicator_count",
    "serving_process_count",
    "ml_import_process_count",
    "model_file_process_count",
    "validated_model_file_count",
    "container_process_hit_count",
    "network_match_count",
    "model_cache_hit_count",
    "download_history_hit_count",
    "error",
]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Scan EC2 instances for AI usage inside containers and processes via SSM."
    )
    parser.add_argument(
        "--regions",
        nargs="+",
        default=[],
        help="Regions to scan (default: all enabled regions in account).",
    )
    parser.add_argument(
        "--instance-ids",
        nargs="+",
        default=[],
        help="Optional instance IDs to scan.",
    )
    parser.add_argument(
        "--name-contains",
        default="",
        help="Optional case-insensitive substring filter on Name tag.",
    )
    parser.add_argument(
        "--profile",
        default="",
        help="Optional AWS profile name.",
    )
    parser.add_argument(
        "--role-arn",
        default="",
        help="Optional IAM role ARN to assume before scanning.",
    )
    parser.add_argument(
        "--external-id",
        default="",
        help="Optional external ID for role assumption.",
    )
    parser.add_argument(
        "--timeout-seconds",
        type=int,
        default=DEFAULT_TIMEOUT_SECONDS,
        help="SSM command timeout per instance.",
    )
    parser.add_argument(
        "--output-json",
        default="ec2_container_ai_usage_report.json",
        help="Output JSON report path.",
    )
    parser.add_argument(
        "--output-csv",
        default="ec2_container_ai_usage_report.csv",
        help="Output CSV report path.",
    )
    return parser.parse_args()


def build_session(profile: str = "", role_arn: str = "", external_id: str = ""):
    if boto3 is None:
        raise RuntimeError("boto3 is not installed. Run: pip install boto3")

    try:
        base = boto3.Session(profile_name=profile) if profile else boto3.Session()
        if not role_arn:
            return base

        sts = base.client("sts")
        kwargs: Dict[str, Any] = {
            "RoleArn": role_arn,
            "RoleSessionName": "EC2ContainerAIUsageScan",
        }
        if external_id:
            kwargs["ExternalId"] = external_id

        creds = sts.assume_role(**kwargs)["Credentials"]
        return boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
        )
    except NoCredentialsError as exc:
        raise RuntimeError("No AWS credentials found.") from exc
    except Exception as exc:
        raise RuntimeError(f"Unable to build AWS session: {exc}") from exc


def get_account_id(session) -> str:
    return session.client("sts").get_caller_identity().get("Account", "")


def resolve_regions(session, explicit_regions: List[str]) -> List[str]:
    if explicit_regions:
        return explicit_regions

    ec2 = session.client("ec2", region_name="us-east-1")
    resp = ec2.describe_regions(AllRegions=False)
    return sorted([r["RegionName"] for r in resp.get("Regions", []) if "RegionName" in r])


def extract_name(tags: Optional[List[Dict[str, str]]]) -> str:
    if not tags:
        return ""
    for t in tags:
        if t.get("Key") == "Name":
            return t.get("Value", "")
    return ""


def is_access_denied_error(exc: Exception) -> bool:
    msg = str(exc).lower()
    return (
        "unauthorizedoperation" in msg
        or "accessdenied" in msg
        or "not authorized" in msg
    )


def list_running_instances(
    session,
    region: str,
    instance_ids: List[str],
    name_contains: str,
) -> List[Dict[str, Any]]:
    ec2 = session.client("ec2", region_name=region)

    filters = [{"Name": "instance-state-name", "Values": ["running"]}]
    kwargs: Dict[str, Any] = {"Filters": filters}
    if instance_ids:
        kwargs["InstanceIds"] = instance_ids

    instances: List[Dict[str, Any]] = []
    paginator = ec2.get_paginator("describe_instances")
    for page in paginator.paginate(**kwargs):
        for reservation in page.get("Reservations", []):
            for inst in reservation.get("Instances", []):
                name = extract_name(inst.get("Tags", []))
                if name_contains and name_contains.lower() not in (name or "").lower():
                    continue
                instances.append(
                    {
                        "instance_id": inst.get("InstanceId", ""),
                        "instance_name": name,
                        "private_ip": inst.get("PrivateIpAddress", ""),
                        "public_ip": inst.get("PublicIpAddress", ""),
                        "state": (inst.get("State") or {}).get("Name", ""),
                        "region": region,
                    }
                )
    return instances


def list_ssm_online_instances(
    session,
    region: str,
    instance_ids: List[str],
) -> List[Dict[str, Any]]:
    ssm = session.client("ssm", region_name=region)
    paginator = ssm.get_paginator("describe_instance_information")
    filtered_ids = set(instance_ids or [])

    instances: List[Dict[str, Any]] = []
    for page in paginator.paginate(
        Filters=[{"Key": "PingStatus", "Values": ["Online"]}]
    ):
        for row in page.get("InstanceInformationList", []):
            iid = row.get("InstanceId", "")
            if not iid:
                continue
            if filtered_ids and iid not in filtered_ids:
                continue
            instances.append(
                {
                    "instance_id": iid,
                    "instance_name": "",
                    "private_ip": "",
                    "public_ip": "",
                    "state": "running",
                    "region": region,
                }
            )
    return instances


def get_online_ssm_instance_ids(session, region: str) -> set:
    ssm = session.client("ssm", region_name=region)
    paginator = ssm.get_paginator("describe_instance_information")
    online = set()
    for page in paginator.paginate(
        Filters=[{"Key": "PingStatus", "Values": ["Online"]}]
    ):
        for row in page.get("InstanceInformationList", []):
            instance_id = row.get("InstanceId")
            if instance_id:
                online.add(instance_id)
    return online


def build_remote_command() -> str:
    return r'''PY_BIN="$(command -v python3 || command -v python || true)"
if [ -z "$PY_BIN" ]; then
  echo '{"scan_status":"error","error":"python_not_found_on_instance"}'
  exit 0
fi

"$PY_BIN" - <<'PY'
import json
import os
import re
import shutil
import socket
import subprocess
import time
import glob
import shlex

MAX_HITS = 30
MAX_SCAN_LINES = 3000

MODEL_FILE_RE = re.compile(r"\.(gguf|safetensors|pt|pth|onnx|bin|ckpt|tflite|pb|h5|keras)(\b|$)", re.IGNORECASE)
ML_IMPORT_RE = re.compile(r"\b(torch|tensorflow|transformers|keras|sklearn|xgboost|lightgbm|catboost|sentence_transformers|langchain|vllm|llama_cpp|onnxruntime|diffusers|peft)\b", re.IGNORECASE)
SERVING_RE = re.compile(r"\b(vllm|ollama|tritonserver|text-generation-launcher|sglang|llama\.cpp|lmstudio|mlserver|ray\s+serve|kserve|bentoml)\b", re.IGNORECASE)
MODEL_DOMAIN_RE = re.compile(r"\b(huggingface\.co|hf\.co|cdn-lfs\.huggingface\.co|modelscope\.cn|ollama\.ai)\b", re.IGNORECASE)
DOWNLOAD_HISTORY_RE = re.compile(r"\b(huggingface\.co|hf\.co|snapshot_download|hf_hub_download|from_pretrained|git\s+lfs|ollama\s+pull)\b", re.IGNORECASE)

MODEL_REPO_DOMAINS = [
    "huggingface.co",
    "hf.co",
    "cdn-lfs.huggingface.co",
    "modelscope.cn",
    "ollama.ai",
]


def run(cmd, timeout=20):
    try:
        proc = subprocess.run(
            cmd,
            shell=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
        )
        return proc.stdout or ""
    except Exception:
        return ""


def push_limited(lst, item):
    if len(lst) < MAX_HITS:
        lst.append(item)


def parse_processes():
    out = run("ps -eo pid,comm,args --no-headers", timeout=20)
    lines = out.splitlines()[:MAX_SCAN_LINES]

    model_file_hits = []
    ml_import_hits = []
    serving_hits = []
    domain_arg_hits = []

    for line in lines:
        parts = line.strip().split(None, 2)
        if len(parts) < 3:
            continue
        pid, comm, args = parts[0], parts[1], parts[2]

        if MODEL_FILE_RE.search(args):
            push_limited(model_file_hits, {"pid": pid, "comm": comm, "args": args[:400]})
        if ML_IMPORT_RE.search(args):
            push_limited(ml_import_hits, {"pid": pid, "comm": comm, "args": args[:400]})
        if SERVING_RE.search(args):
            push_limited(serving_hits, {"pid": pid, "comm": comm, "args": args[:400]})
        if MODEL_DOMAIN_RE.search(args):
            push_limited(domain_arg_hits, {"pid": pid, "comm": comm, "args": args[:400]})

    return model_file_hits, ml_import_hits, serving_hits, domain_arg_hits


def parse_lsof_model_files():
    if not shutil.which("lsof"):
        return []
    out = run("lsof -nP 2>/dev/null", timeout=25)
    hits = []
    for line in out.splitlines()[:MAX_SCAN_LINES]:
        if MODEL_FILE_RE.search(line):
            push_limited(hits, line[:400])
    return hits


def parse_container_processes():
    results = []
    runtimes = ["docker", "podman"]

    for runtime in runtimes:
        if not shutil.which(runtime):
            continue

        ps_out = run(f"{runtime} ps --format '{{{{.ID}}}}|{{{{.Image}}}}|{{{{.Names}}}}'", timeout=20)
        for row in ps_out.splitlines()[:200]:
            fields = row.split("|", 2)
            if len(fields) < 3:
                continue
            cid, image, name = fields[0], fields[1], fields[2]
            top_out = run(f"{runtime} top {cid} -eo pid,comm,args", timeout=20)
            for line in top_out.splitlines()[1:500]:
                if not line.strip():
                    continue
                if ML_IMPORT_RE.search(line) or SERVING_RE.search(line) or MODEL_FILE_RE.search(line) or MODEL_DOMAIN_RE.search(line):
                    push_limited(
                        results,
                        {
                            "runtime": runtime,
                            "container_id": cid,
                            "container_name": name,
                            "image": image,
                            "process": line[:400],
                        },
                    )
    return results


def resolve_domain_ips(domains):
    mapping = {}
    for d in domains:
        ips = set()
        try:
            infos = socket.getaddrinfo(d, None)
            for info in infos:
                ip = info[4][0]
                if ip:
                    ips.add(ip)
        except Exception:
            pass
        mapping[d] = sorted(ips)
    return mapping


def parse_network_matches(domain_ip_map):
    if shutil.which("ss"):
        out = run("ss -tunpH", timeout=20)
    elif shutil.which("netstat"):
        out = run("netstat -tunp", timeout=20)
    else:
        return []

    ip_to_domains = {}
    for domain, ips in domain_ip_map.items():
        for ip in ips:
            ip_to_domains.setdefault(ip, set()).add(domain)

    hits = []
    ipv4_re = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
    for line in out.splitlines()[:MAX_SCAN_LINES]:
        ips = ipv4_re.findall(line)
        matched = set()
        for ip in ips:
            if ip in ip_to_domains:
                matched.update(ip_to_domains[ip])
        if matched:
            push_limited(
                hits,
                {
                    "domains": sorted(matched),
                    "connection": line[:500],
                },
            )
    return hits


def parse_model_cache_artifacts():
    paths = [
        "/root/.cache/huggingface",
        "/var/tmp/huggingface",
        "/tmp/huggingface",
        "/usr/local/share/huggingface",
        "/var/lib/ollama/models",
    ]

    # Include per-user cache paths commonly used by huggingface_hub.
    paths.extend(glob.glob("/home/*/.cache/huggingface"))

    hits = []
    for p in paths:
        if not os.path.exists(p):
            continue
        if os.path.isfile(p):
            if MODEL_FILE_RE.search(p):
                push_limited(hits, {"path": p, "kind": "file"})
            continue

        # Keep this lightweight: sample a small number of files.
        sampled = 0
        for root, _, files in os.walk(p):
            for name in files:
                full = os.path.join(root, name)
                if (
                    MODEL_FILE_RE.search(name)
                    or name.endswith(".json")
                    or name.endswith(".lock")
                    or "blobs" in full
                    or "snapshots" in full
                ):
                    push_limited(hits, {"path": full[:500], "kind": "cache_artifact"})
                sampled += 1
                if sampled >= 600 or len(hits) >= MAX_HITS:
                    break
            if sampled >= 600 or len(hits) >= MAX_HITS:
                break
    return hits


def parse_download_history_hits():
    hits = []
    history_files = [
        "/root/.bash_history",
        "/root/.zsh_history",
    ]
    history_files.extend(glob.glob("/home/*/.bash_history"))
    history_files.extend(glob.glob("/home/*/.zsh_history"))

    for hist in history_files:
        try:
            if not os.path.isfile(hist):
                continue
            with open(hist, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()[-4000:]
            for line in lines:
                txt = line.strip()
                if not txt:
                    continue
                if DOWNLOAD_HISTORY_RE.search(txt):
                    push_limited(hits, {"history_file": hist, "command": txt[:500]})
                if len(hits) >= MAX_HITS:
                    return hits
        except Exception:
            continue
    return hits


def parse_model_path_candidates(model_file_process_hits, model_file_lsof_hits, model_cache_hits):
    candidates = set()

    # Process args may contain quoted paths.
    for item in model_file_process_hits:
        args = item.get("args", "")
        try:
            parts = shlex.split(args)
        except Exception:
            parts = args.split()
        for p in parts:
            if MODEL_FILE_RE.search(p):
                path = p.strip('"\'')
                if path.startswith("/"):
                    candidates.add(path)

    # lsof lines typically end with NAME path.
    for line in model_file_lsof_hits:
        parts = line.split()
        if not parts:
            continue
        possible = parts[-1].strip()
        if possible.startswith("/") and MODEL_FILE_RE.search(possible):
            candidates.add(possible)

    for item in model_cache_hits:
        path = item.get("path", "")
        if path.startswith("/") and MODEL_FILE_RE.search(path):
            candidates.add(path)

    return sorted(candidates)


def likely_safetensors(path):
    try:
        size = os.path.getsize(path)
        if size < 16:
            return False
        with open(path, "rb") as f:
            hdr = f.read(8)
            if len(hdr) != 8:
                return False
            meta_len = int.from_bytes(hdr, "little", signed=False)
            # Lightweight plausibility check for safetensors header size.
            if meta_len <= 0 or meta_len > 64 * 1024 * 1024:
                return False
            if 8 + meta_len > size:
                return False
        return True
    except Exception:
        return False


def validate_model_paths(paths):
    validated = []
    for p in paths[:80]:
        try:
            if not os.path.isfile(p):
                continue
            ext = os.path.splitext(p)[1].lower()
            reason = ""

            if ext == ".safetensors" and likely_safetensors(p):
                reason = "safetensors_header_ok"
            elif ext in {".gguf", ".onnx", ".pt", ".pth", ".bin", ".ckpt", ".tflite", ".pb", ".h5", ".keras"}:
                if os.path.getsize(p) >= 1024:
                    reason = "known_model_extension"

            if reason:
                push_limited(validated, {"path": p[:500], "reason": reason})
        except Exception:
            continue
    return validated


hostname = run("hostname", timeout=5).strip()
model_file_process_hits, ml_import_hits, serving_hits, domain_arg_hits = parse_processes()
model_file_lsof_hits = parse_lsof_model_files()
container_hits = parse_container_processes()
domain_ip_map = resolve_domain_ips(MODEL_REPO_DOMAINS)
network_hits = parse_network_matches(domain_ip_map)
model_cache_hits = parse_model_cache_artifacts()
download_history_hits = parse_download_history_hits()
model_path_candidates = parse_model_path_candidates(
    model_file_process_hits,
    model_file_lsof_hits,
    model_cache_hits,
)
validated_model_file_hits = validate_model_paths(model_path_candidates)

indicator_count = (
    len(model_file_process_hits)
    + len(ml_import_hits)
    + len(serving_hits)
    + len(domain_arg_hits)
    + len(model_file_lsof_hits)
    + len(container_hits)
    + len(network_hits)
    + len(model_cache_hits)
    + len(download_history_hits)
)

signal_types = {
    "serving_process": len(serving_hits) > 0,
    "ml_import_process": len(ml_import_hits) > 0,
    "validated_model_file": len(validated_model_file_hits) > 0,
    "container_process": len(container_hits) > 0,
    "network_model_repo": len(network_hits) > 0,
    "model_cache": len(model_cache_hits) > 0,
    "download_history": len(download_history_hits) > 0,
    "domain_arg": len(domain_arg_hits) > 0,
}
signal_type_count = sum(1 for v in signal_types.values() if v)

has_ai_usage = False
if len(serving_hits) > 0:
    # Serving process names are treated as direct evidence.
    has_ai_usage = True
elif len(validated_model_file_hits) > 0 and (
    len(ml_import_hits) > 0
    or len(network_hits) > 0
    or len(container_hits) > 0
    or len(model_cache_hits) > 0
    or len(download_history_hits) > 0
    or len(domain_arg_hits) > 0
):
    has_ai_usage = True
elif signal_type_count >= 2:
    has_ai_usage = True

if len(serving_hits) > 0 or len(model_file_process_hits) > 0 or len(container_hits) > 0:
    confidence = "high"
elif len(ml_import_hits) > 0 or len(network_hits) > 0 or len(model_cache_hits) > 0:
    confidence = "medium"
elif indicator_count > 0:
    confidence = "low"
else:
    confidence = "none"

result = {
    "scan_status": "ok",
    "scanned_at": int(time.time()),
    "hostname": hostname,
    "has_ai_usage": has_ai_usage,
    "confidence": confidence,
    "indicator_count": indicator_count,
    "signal_type_count": signal_type_count,
    "signal_types": signal_types,
    "serving_process_hits": serving_hits,
    "ml_import_process_hits": ml_import_hits,
    "model_file_process_hits": model_file_process_hits,
    "model_file_open_hits": model_file_lsof_hits,
    "validated_model_file_hits": validated_model_file_hits,
    "container_process_hits": container_hits,
    "network_model_repo_hits": network_hits,
    "model_cache_hits": model_cache_hits,
    "download_history_hits": download_history_hits,
    "domain_arg_hits": domain_arg_hits,
    "domain_ip_resolution": domain_ip_map,
}

print(json.dumps(result, separators=(",", ":")))
PY'''


def parse_instance_scan_json(stdout: str) -> Tuple[Dict[str, Any], str]:
    data: Dict[str, Any] = {}
    err = ""
    raw = (stdout or "").strip()
    if not raw:
        return data, "empty_output"

    start = raw.find("{")
    end = raw.rfind("}")
    if start == -1 or end == -1 or end <= start:
        return data, "json_not_found_in_output"

    candidate = raw[start : end + 1]
    try:
        data = json.loads(candidate)
    except json.JSONDecodeError:
        err = "invalid_json_output"
    return data, err


def run_ssm_scan(
    session,
    region: str,
    instance_id: str,
    timeout_seconds: int,
) -> Tuple[Dict[str, Any], str]:
    ssm = session.client("ssm", region_name=region)
    command = build_remote_command()

    try:
        send = ssm.send_command(
            InstanceIds=[instance_id],
            DocumentName="AWS-RunShellScript",
            Parameters={"commands": [command]},
            TimeoutSeconds=timeout_seconds,
            CloudWatchOutputConfig={"CloudWatchOutputEnabled": False},
        )
        command_id = send["Command"]["CommandId"]
    except Exception as exc:
        return {}, f"send_command_failed: {exc}"

    final_status = "Unknown"
    invocation: Dict[str, Any] = {}

    for _ in range(DEFAULT_MAX_ATTEMPTS):
        time.sleep(DEFAULT_POLL_SECONDS)
        try:
            invocation = ssm.get_command_invocation(
                CommandId=command_id,
                InstanceId=instance_id,
            )
            final_status = invocation.get("Status", "Unknown")
            if final_status in {
                "Success",
                "Failed",
                "TimedOut",
                "Cancelled",
                "Undeliverable",
                "Terminated",
            }:
                break
        except ssm.exceptions.InvocationDoesNotExist:
            continue
        except Exception as exc:
            return {}, f"get_command_invocation_failed: {exc}"

    if final_status != "Success":
        stderr = (invocation.get("StandardErrorContent") or "").strip()
        return {}, f"command_status_{final_status.lower()}: {stderr[:300]}"

    stdout = invocation.get("StandardOutputContent", "")
    parsed, parse_err = parse_instance_scan_json(stdout)
    if parse_err:
        return {}, parse_err

    return parsed, ""


def flatten_csv_row(
    account_id: str,
    inst: Dict[str, Any],
    report: Dict[str, Any],
    scan_status: str,
    error: str,
) -> Dict[str, Any]:
    return {
        "time": utc_now_iso(),
        "account_id": account_id,
        "region": inst.get("region", ""),
        "instance_id": inst.get("instance_id", ""),
        "instance_name": inst.get("instance_name", ""),
        "private_ip": inst.get("private_ip", ""),
        "public_ip": inst.get("public_ip", ""),
        "state": inst.get("state", ""),
        "ssm_online": str(inst.get("ssm_online", False)).lower(),
        "scan_status": scan_status,
        "has_ai_usage": str(bool(report.get("has_ai_usage", False))).lower(),
        "confidence": report.get("confidence", "none"),
        "indicator_count": report.get("indicator_count", 0),
        "serving_process_count": len(report.get("serving_process_hits", []) or []),
        "ml_import_process_count": len(report.get("ml_import_process_hits", []) or []),
        "model_file_process_count": (
            len(report.get("model_file_process_hits", []) or [])
            + len(report.get("model_file_open_hits", []) or [])
        ),
        "validated_model_file_count": len(report.get("validated_model_file_hits", []) or []),
        "container_process_hit_count": len(report.get("container_process_hits", []) or []),
        "network_match_count": len(report.get("network_model_repo_hits", []) or []),
        "model_cache_hit_count": len(report.get("model_cache_hits", []) or []),
        "download_history_hit_count": len(report.get("download_history_hits", []) or []),
        "error": error,
    }


def write_json(path: str, payload: Dict[str, Any]) -> None:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def write_csv(path: str, rows: List[Dict[str, Any]]) -> None:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)


def _true_signal_names(signal_types: Dict[str, Any]) -> List[str]:
    names: List[str] = []
    for k, v in (signal_types or {}).items():
        if v:
            names.append(k)
    return names


def build_instance_interpretation(scan_status: str, error: str, report: Dict[str, Any]) -> Dict[str, Any]:
    if scan_status == "skipped":
        return {
            "verdict": "not_scanned",
            "reason": error or "instance_skipped",
            "key_findings": ["Instance was not scanned."],
            "recommended_next_steps": [
                "Ensure instance is SSM online before running scan.",
            ],
        }

    if scan_status == "error":
        return {
            "verdict": "scan_error",
            "reason": error or "scan_failed",
            "key_findings": ["Scan failed for this instance."],
            "recommended_next_steps": [
                "Check SSM command invocation and IAM permissions.",
            ],
        }

    has_ai_usage = bool(report.get("has_ai_usage", False))
    confidence = report.get("confidence", "none")
    signal_types = report.get("signal_types") or {}
    detected_signals = _true_signal_names(signal_types)

    verdict = "ai_usage_detected" if has_ai_usage else "no_strong_ai_evidence"
    key_findings: List[str] = []
    if has_ai_usage:
        key_findings.append("AI usage indicators were detected on the instance.")
    else:
        key_findings.append("No strong AI usage evidence was detected.")

    if signal_types.get("serving_process"):
        key_findings.append("Model serving process signature detected.")
    if signal_types.get("ml_import_process"):
        key_findings.append("ML library imports were observed in active process args.")
    if signal_types.get("model_cache"):
        key_findings.append("Model cache artifacts were found on disk.")
    if signal_types.get("download_history"):
        key_findings.append("Shell history includes model download/use commands.")

    validated_hits = report.get("validated_model_file_hits") or []
    confirmed_model_paths = [
        x.get("path", "")
        for x in validated_hits
        if x.get("path", "") and not x.get("path", "").startswith(NOISY_SYSTEM_PATH_PREFIXES)
    ]

    evidence_highlights = {
        "confidence": confidence,
        "detected_signals": detected_signals,
        "serving_process_count": len(report.get("serving_process_hits") or []),
        "ml_import_process_count": len(report.get("ml_import_process_hits") or []),
        "confirmed_model_path_samples": confirmed_model_paths[:3],
        "model_cache_hit_count": len(report.get("model_cache_hits") or []),
        "download_history_hit_count": len(report.get("download_history_hits") or []),
    }

    recommended_next_steps = [
        "Review process evidence and validate owner/business justification.",
        "Investigate unfamiliar model sources or commands in shell history.",
    ]
    if signal_types.get("serving_process"):
        recommended_next_steps.append("Confirm serving endpoint exposure and access controls.")

    return {
        "verdict": verdict,
        "reason": "signal_correlation",
        "key_findings": key_findings,
        "evidence_highlights": evidence_highlights,
        "recommended_next_steps": recommended_next_steps,
    }


def build_human_summary(results: List[Dict[str, Any]]) -> Dict[str, Any]:
    scanned = [r for r in results if r.get("scan_status") == "ok"]
    skipped = [r for r in results if r.get("scan_status") == "skipped"]
    errored = [r for r in results if r.get("scan_status") == "error"]
    detected = [r for r in scanned if (r.get("report") or {}).get("has_ai_usage")]

    return {
        "overall_verdict": "ai_activity_found" if detected else "no_ai_activity_found",
        "instances_scanned": len(scanned),
        "instances_with_ai_usage": len(detected),
        "instances_skipped": len(skipped),
        "instances_failed": len(errored),
        "detected_instance_ids": [r.get("instance_id", "") for r in detected],
        "quick_read": (
            f"Scanned {len(scanned)} instance(s); "
            f"AI usage detected on {len(detected)} instance(s); "
            f"{len(skipped)} skipped; {len(errored)} failed."
        ),
    }


def main() -> int:
    args = parse_args()

    try:
        session = build_session(
            profile=args.profile,
            role_arn=args.role_arn,
            external_id=args.external_id,
        )
    except RuntimeError as exc:
        print(f"ERROR: {exc}")
        return 1

    try:
        account_id = get_account_id(session)
        regions = resolve_regions(session, args.regions)
    except (BotoCoreError, ClientError, Exception) as exc:
        print(f"ERROR: failed to resolve account/regions: {exc}")
        return 1

    print(f"Scanning account: {account_id}")
    print(f"Regions: {', '.join(regions)}")

    all_instances: List[Dict[str, Any]] = []
    explicit_targets: List[Dict[str, Any]] = []
    explicit_target_keys = set()
    for region in regions:
        try:
            region_instances = list_running_instances(
                session=session,
                region=region,
                instance_ids=args.instance_ids,
                name_contains=args.name_contains,
            )
            all_instances.extend(region_instances)
            print(f"  {region}: {len(region_instances)} running instances")
        except Exception as exc:
            if is_access_denied_error(exc):
                print(
                    f"  {region}: no ec2:DescribeInstances permission, falling back to SSM-managed online instances"
                )
                try:
                    region_instances = list_ssm_online_instances(
                        session=session,
                        region=region,
                        instance_ids=args.instance_ids,
                    )
                    all_instances.extend(region_instances)
                    print(f"  {region}: {len(region_instances)} SSM online instances")
                    if args.name_contains:
                        print(
                            "    note: --name-contains is ignored in SSM fallback mode (EC2 tag read is unavailable)"
                        )
                except Exception as ssm_exc:
                    print(f"  {region}: failed SSM fallback listing: {ssm_exc}")
            else:
                print(f"  {region}: error listing instances: {exc}")

        # If users explicitly provide instance IDs, keep direct targets so scan can proceed
        # even when describe/list permissions are unavailable.
        for iid in args.instance_ids:
            key = (region, iid)
            if key in explicit_target_keys:
                continue
            explicit_target_keys.add(key)
            explicit_targets.append(
                {
                    "instance_id": iid,
                    "instance_name": "",
                    "private_ip": "",
                    "public_ip": "",
                    "state": "unknown",
                    "region": region,
                    "explicit_target": True,
                }
            )

    if explicit_targets:
        existing = {(x.get("region"), x.get("instance_id")) for x in all_instances}
        added = 0
        for t in explicit_targets:
            key = (t.get("region"), t.get("instance_id"))
            if key not in existing:
                all_instances.append(t)
                added += 1
        if added > 0:
            print(f"  Added {added} explicit instance targets for direct scan attempts")

    if not all_instances:
        payload = {
            "generated_at": utc_now_iso(),
            "account_id": account_id,
            "regions": regions,
            "summary": {
                "instances_total": 0,
                "instances_scanned": 0,
                "instances_with_ai_indicators": 0,
                "instances_skipped_no_ssm": 0,
                "errors": 0,
            },
            "instances": [],
        }
        write_json(args.output_json, payload)
        write_csv(args.output_csv, [])
        print("No running instances found for the selected filters.")
        print(f"JSON: {args.output_json}")
        print(f"CSV : {args.output_csv}")
        return 0

    csv_rows: List[Dict[str, Any]] = []
    results: List[Dict[str, Any]] = []

    grouped: Dict[str, List[Dict[str, Any]]] = {}
    for inst in all_instances:
        grouped.setdefault(inst["region"], []).append(inst)

    for region, instances in grouped.items():
        print(f"\nRegion {region}: preparing SSM target set")
        online_lookup_available = True
        try:
            online_ssm = get_online_ssm_instance_ids(session, region)
        except Exception as exc:
            print(f"  Failed to list SSM online instances: {exc}")
            online_ssm = set()
            online_lookup_available = False

        for inst in instances:
            instance_id = inst["instance_id"]
            explicit_target = bool(inst.get("explicit_target", False))

            # If we cannot list SSM online instances but this target was explicitly requested,
            # attempt the command directly instead of skipping.
            if explicit_target and not online_lookup_available:
                inst["ssm_online"] = True
            else:
                inst["ssm_online"] = instance_id in online_ssm

            if not inst["ssm_online"]:
                error = "instance_not_ssm_online"
                row = flatten_csv_row(
                    account_id=account_id,
                    inst=inst,
                    report={},
                    scan_status="skipped",
                    error=error,
                )
                csv_rows.append(row)
                results.append(
                    {
                        **inst,
                        "scan_status": "skipped",
                        "error": error,
                        "report": {},
                        "interpretation": build_instance_interpretation("skipped", error, {}),
                    }
                )
                print(f"  {instance_id}: skipped (not SSM online)")
                continue

            print(f"  {instance_id}: scanning via SSM...")
            report, error = run_ssm_scan(
                session=session,
                region=region,
                instance_id=instance_id,
                timeout_seconds=args.timeout_seconds,
            )

            status = "ok" if not error else "error"
            csv_rows.append(
                flatten_csv_row(
                    account_id=account_id,
                    inst=inst,
                    report=report,
                    scan_status=status,
                    error=error,
                )
            )

            results.append(
                {
                    **inst,
                    "scan_status": status,
                    "error": error,
                    "report": report,
                    "interpretation": build_instance_interpretation(status, error, report),
                }
            )

            if error:
                print(f"    error: {error}")
            else:
                ai = report.get("has_ai_usage", False)
                conf = report.get("confidence", "none")
                count = report.get("indicator_count", 0)
                print(f"    ai_usage={ai} confidence={conf} indicators={count}")

    instances_scanned = sum(1 for r in results if r["scan_status"] == "ok")
    instances_with_ai = sum(
        1 for r in results if r["scan_status"] == "ok" and r.get("report", {}).get("has_ai_usage")
    )
    instances_skipped = sum(1 for r in results if r["scan_status"] == "skipped")
    error_count = sum(1 for r in results if r["scan_status"] == "error")

    payload = {
        "generated_at": utc_now_iso(),
        "account_id": account_id,
        "regions": regions,
        "summary": {
            "instances_total": len(results),
            "instances_scanned": instances_scanned,
            "instances_with_ai_indicators": instances_with_ai,
            "instances_skipped_no_ssm": instances_skipped,
            "errors": error_count,
        },
        "human_summary": build_human_summary(results),
        "instances": results,
    }

    write_json(args.output_json, payload)
    write_csv(args.output_csv, csv_rows)

    print("\nScan complete")
    print(json.dumps(payload["summary"], indent=2))
    print(f"JSON report: {os.path.abspath(args.output_json)}")
    print(f"CSV report : {os.path.abspath(args.output_csv)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
