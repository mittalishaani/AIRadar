#!/usr/bin/env python3
"""
AI Inventory sidecar runtime agent (merged mode).

Combines both behaviors from previous versions:
- full scoring (process/packages/files/env/network/container hints)
- strict scoring (process + model files only)

Switch mode using --scoring-mode or AI_INVENTORY_SCORING_MODE.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import socket
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List
from urllib.request import Request, urlopen

try:
    import boto3
except Exception:  # pragma: no cover
    boto3 = None

AI_KEYWORDS_RE = re.compile(
    r"\b(ai|ml|llm|genai|inference|embedding|transformer|diffusion|bert|gpt|ollama|vllm|triton|langchain|sagemaker|bedrock)\b",
    re.IGNORECASE,
)
AI_PACKAGE_RE = re.compile(
    r"\b(torch|tensorflow|keras|transformers|sentence-transformers|vllm|llama-cpp-python|onnxruntime|xgboost|lightgbm|catboost|scikit-learn|diffusers|peft|langchain|haystack|faiss|chromadb|openai|anthropic|cohere|huggingface-hub|tritonclient)\b",
    re.IGNORECASE,
)
MODEL_FILE_RE = re.compile(
    r"\.(gguf|safetensors|pt|pth|onnx|bin|ckpt|tflite|pb|h5|keras)(\b|$)",
    re.IGNORECASE,
)
MODEL_DOMAIN_RE = re.compile(
    r"(huggingface\.co|hf\.co|cdn-lfs\.huggingface\.co|modelscope\.cn|ollama\.ai|openai\.com|anthropic\.com)",
    re.IGNORECASE,
)

DEFAULT_SCAN_DIRS = ["/models", "/app", "/opt", "/workspace", "/srv", "/home"]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def run(cmd: str, timeout: int = 20) -> tuple[int, str, str]:
    try:
        p = subprocess.run(
            cmd,
            shell=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
        )
        return p.returncode, p.stdout.strip(), p.stderr.strip()
    except Exception as exc:
        return 1, "", str(exc)


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="AI inventory sidecar agent")
    p.add_argument("--once", action="store_true", help="Run one inventory cycle and exit")
    p.add_argument("--interval-seconds", type=int, default=int(os.getenv("AI_INVENTORY_INTERVAL_SECONDS", "300")))
    p.add_argument("--output-dir", default=os.getenv("AI_INVENTORY_OUTPUT_DIR", "/tmp/ai_inventory_reports"))
    p.add_argument("--s3-bucket", default=os.getenv("AI_INVENTORY_S3_BUCKET", ""))
    p.add_argument("--s3-prefix", default=os.getenv("AI_INVENTORY_S3_PREFIX", "ai-inventory"))
    p.add_argument("--max-files", type=int, default=300)
    p.add_argument("--scan-dirs", nargs="*", default=DEFAULT_SCAN_DIRS)
    p.add_argument(
        "--cross-container-scan",
        action="store_true",
        default=os.getenv("AI_INVENTORY_CROSS_CONTAINER_SCAN", "true").lower() in {"1", "true", "yes"},
        help="Enable sibling container inspection via /proc/<pid>/root when task PID namespace is shared.",
    )
    p.add_argument(
        "--scoring-mode",
        choices=["full", "strict_process_and_model_files"],
        default=os.getenv("AI_INVENTORY_SCORING_MODE", "full"),
        help="Scoring mode: full signals, or strict process/files-only scoring.",
    )
    return p.parse_args()


def fetch_json(url: str) -> tuple[Dict[str, Any], str]:
    try:
        req = Request(url, method="GET")
        with urlopen(req, timeout=10) as resp:
            raw = resp.read().decode("utf-8", errors="ignore")
        if not raw:
            return {}, "empty_response"
    except Exception as exc:
        return {}, str(exc)
    try:
        return json.loads(raw), ""
    except Exception as exc:
        return {}, f"json_parse_failed: {exc}"


def get_ecs_metadata() -> Dict[str, Any]:
    base = os.getenv("ECS_CONTAINER_METADATA_URI_V4", "")
    if not base:
        return {
            "platform": "unknown",
            "task": {},
            "container": {},
            "containers": [],
            "errors": ["ECS_CONTAINER_METADATA_URI_V4 not set"],
        }

    task, task_err = fetch_json(f"{base}/task")
    container, container_err = fetch_json(base)
    containers = task.get("Containers", []) if isinstance(task, dict) else []
    errs = [e for e in [task_err, container_err] if e]
    return {
        "platform": "ecs",
        "task": task if isinstance(task, dict) else {},
        "container": container if isinstance(container, dict) else {},
        "containers": containers if isinstance(containers, list) else [],
        "errors": errs,
    }


def read_proc_cmdline(pid: str) -> str:
    p = Path(f"/proc/{pid}/cmdline")
    if not p.exists():
        return ""
    try:
        raw = p.read_bytes().replace(b"\x00", b" ").decode("utf-8", errors="ignore").strip()
        return raw
    except Exception:
        return ""


def read_proc_comm(pid: str) -> str:
    p = Path(f"/proc/{pid}/comm")
    if not p.exists():
        return ""
    try:
        return p.read_text(encoding="utf-8", errors="ignore").strip()
    except Exception:
        return ""


def read_proc_text(pid: str, name: str) -> str:
    p = Path(f"/proc/{pid}/{name}")
    if not p.exists():
        return ""
    try:
        return p.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return ""


def enumerate_proc_lines() -> tuple[List[str], List[str]]:
    lines: List[str] = []
    errors: List[str] = []
    proc = Path("/proc")
    if not proc.exists():
        return [], ["/proc not available"]

    for entry in proc.iterdir():
        if not entry.is_dir() or not entry.name.isdigit():
            continue
        pid = entry.name
        cmdline = read_proc_cmdline(pid)
        comm = read_proc_comm(pid)
        if cmdline or comm:
            lines.append(f"{pid} {comm} {cmdline}".strip())
    if not lines:
        errors.append("no process entries read from /proc")
    return lines, errors


def pid_matches_container_id(pid: str, container_id: str) -> bool:
    if not container_id:
        return False
    short = container_id[:12]
    cgroup = read_proc_text(pid, "cgroup")
    if container_id in cgroup or (short and short in cgroup):
        return True
    mountinfo = read_proc_text(pid, "mountinfo")
    if container_id in mountinfo or (short and short in mountinfo):
        return True
    return False


def find_pid_for_container(container_id: str, process_lines: List[str]) -> str:
    if not container_id:
        return ""
    short = container_id[:12]

    for ln in process_lines:
        if short and short in ln:
            parts = ln.split(" ", 1)
            if parts and parts[0].isdigit():
                return parts[0]

    proc = Path("/proc")
    if not proc.exists():
        return ""
    for entry in proc.iterdir():
        if not entry.is_dir() or not entry.name.isdigit():
            continue
        if pid_matches_container_id(entry.name, container_id):
            return entry.name
    return ""


def read_pid_mnt_ns(pid: str) -> str:
    try:
        return os.readlink(f"/proc/{pid}/ns/mnt")
    except Exception:
        return ""


def group_pids_by_mount_namespace(process_lines: List[str]) -> Dict[str, List[str]]:
    groups: Dict[str, List[str]] = {}
    for ln in process_lines:
        pid = ln.split(" ", 1)[0]
        if not pid.isdigit():
            continue
        ns = read_pid_mnt_ns(pid)
        if not ns:
            continue
        groups.setdefault(ns, []).append(pid)
    return groups


def map_containers_by_mount_namespace(
    containers: List[Dict[str, Any]],
    process_lines: List[str],
    own_docker_id: str,
) -> tuple[Dict[str, str], List[str]]:
    errors: List[str] = []
    groups = group_pids_by_mount_namespace(process_lines)
    if not groups:
        errors.append("no mount namespaces discovered (check SYS_PTRACE capability and pidMode=task)")
        return {}, errors

    own_ns = read_pid_mnt_ns(str(os.getpid()))
    sibling_groups = {ns: pids for ns, pids in groups.items() if ns != own_ns}
    if not sibling_groups:
        errors.append("only this container's mount namespace is visible -- siblings not reachable")
        return {}, errors

    reps = sorted((min(int(p) for p in pids), ns) for ns, pids in sibling_groups.items())
    siblings = [c for c in containers if str(c.get("DockerId", "")) != own_docker_id]

    if len(reps) != len(siblings):
        errors.append(
            f"mount namespace count ({len(reps)}) != sibling container count ({len(siblings)}); "
            "labels below are positional best-effort, verify against docker_id"
        )

    pid_map: Dict[str, str] = {}
    for (min_pid, _ns), container in zip(reps, siblings):
        name = str(container.get("Name", "")).strip() or str(container.get("DockerId", ""))[:12]
        pid_map[name] = str(min_pid)
    return pid_map, errors


def collect_process_inventory() -> Dict[str, Any]:
    rc, out, err = run("ps -eo pid,comm,args --no-headers", timeout=20)
    errors: List[str] = []
    if rc != 0 or not out:
        errors.append(err or "ps failed")
        lines, proc_errors = enumerate_proc_lines()
        errors.extend(proc_errors)
    else:
        lines = [ln.strip() for ln in out.splitlines() if ln.strip()]

    ai_hits = [ln[:500] for ln in lines if AI_KEYWORDS_RE.search(ln)]
    model_hits = [ln[:500] for ln in lines if MODEL_FILE_RE.search(ln)]
    return {
        "lines": lines[:400],
        "ai_hits": ai_hits[:200],
        "model_hits": model_hits[:200],
        "errors": errors[:20],
    }


def collect_packages() -> Dict[str, Any]:
    rc, out, err = run(
        "python3 -m pip list --format=freeze 2>/dev/null || "
        "python -m pip list --format=freeze 2>/dev/null || "
        "pip list --format=freeze 2>/dev/null",
        timeout=30,
    )
    if rc != 0:
        return {"python_packages": [], "ai_packages": [], "errors": [err or "pip list failed"]}

    pkgs = [ln.strip() for ln in out.splitlines() if ln.strip()]
    ai = [p for p in pkgs if AI_PACKAGE_RE.search(p.split("==", 1)[0])]
    return {"python_packages": pkgs[:700], "ai_packages": ai[:300], "errors": []}


def collect_files(scan_dirs: List[str], max_files: int) -> Dict[str, Any]:
    found: List[Dict[str, Any]] = []
    errors: List[str] = []
    remaining = max(max_files, 1)

    for raw in scan_dirs:
        d = Path(raw)
        if not d.exists() or not d.is_dir():
            continue
        try:
            for p in d.rglob("*"):
                if remaining <= 0:
                    break
                if not p.is_file():
                    continue
                remaining -= 1
                s = str(p)
                if MODEL_FILE_RE.search(s):
                    stat = p.stat()
                    found.append(
                        {
                            "path": s,
                            "size": stat.st_size,
                            "mtime": datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat(),
                        }
                    )
        except Exception as exc:
            errors.append(f"{d}: {exc}")
        if remaining <= 0:
            break

    return {"model_files": found[:500], "errors": errors[:20]}


def collect_packages_from_root(root_prefix: str) -> Dict[str, Any]:
    candidates = [
        f"{root_prefix}/usr/local/lib",
        f"{root_prefix}/usr/lib",
        f"{root_prefix}/opt",
        f"{root_prefix}/app",
        f"{root_prefix}/workspace",
    ]
    hits: List[str] = []
    errors: List[str] = []
    scanned = 0

    for c in candidates:
        p = Path(c)
        if not p.exists() or not p.is_dir():
            continue
        try:
            for fp in p.rglob("*"):
                if not fp.is_file():
                    continue
                scanned += 1
                name = fp.name
                if AI_PACKAGE_RE.search(name):
                    hits.append(str(fp)[:500])
                if scanned >= 5000:
                    break
            if scanned >= 5000:
                break
        except Exception as exc:
            errors.append(f"{p}: {exc}")

    return {
        "ai_package_paths": sorted(set(hits))[:400],
        "files_scanned": scanned,
        "errors": errors[:20],
    }


def collect_files_from_root(root_prefix: str, scan_dirs: List[str], max_files: int) -> Dict[str, Any]:
    found: List[Dict[str, Any]] = []
    errors: List[str] = []
    remaining = max(max_files, 1)

    for raw in scan_dirs:
        rel = raw.lstrip("/")
        d = Path(root_prefix) / rel
        if not d.exists() or not d.is_dir():
            continue
        try:
            for p in d.rglob("*"):
                if remaining <= 0:
                    break
                if not p.is_file():
                    continue
                remaining -= 1
                s = str(p)
                if MODEL_FILE_RE.search(s):
                    try:
                        stat = p.stat()
                        found.append(
                            {
                                "path": s,
                                "size": stat.st_size,
                                "mtime": datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat(),
                            }
                        )
                    except Exception:
                        found.append({"path": s, "size": -1, "mtime": ""})
        except Exception as exc:
            errors.append(f"{d}: {exc}")
        if remaining <= 0:
            break

    return {"model_files": found[:500], "errors": errors[:20]}


def collect_env() -> Dict[str, Any]:
    env_items = [f"{k}={v}" for k, v in os.environ.items()]
    return {
        "ai_hits": [e for e in env_items if AI_KEYWORDS_RE.search(e)][:200],
        "model_hits": [e for e in env_items if MODEL_FILE_RE.search(e)][:200],
        "domain_hits": [e for e in env_items if MODEL_DOMAIN_RE.search(e)][:200],
    }


def collect_network() -> Dict[str, Any]:
    cmds = ["ss -tunap 2>/dev/null", "netstat -tunap 2>/dev/null", "cat /proc/net/tcp /proc/net/tcp6 2>/dev/null"]
    for cmd in cmds:
        rc, out, err = run(cmd, timeout=20)
        if rc == 0 and out:
            lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
            hits = [ln[:500] for ln in lines if AI_KEYWORDS_RE.search(ln) or MODEL_DOMAIN_RE.search(ln)]
            return {"hits": hits[:200], "errors": []}
    return {"hits": [], "errors": ["network command unavailable"]}


def infer_per_container(metadata: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for c in metadata.get("containers", []):
        name = c.get("Name", "")
        image = c.get("Image", "")
        labels = c.get("Labels", {}) if isinstance(c.get("Labels", {}), dict) else {}
        ai_hints: List[str] = []
        if AI_KEYWORDS_RE.search(name):
            ai_hints.append(f"name:{name}")
        if AI_KEYWORDS_RE.search(image):
            ai_hints.append(f"image:{image}")
        for k, v in labels.items():
            pair = f"{k}={v}"
            if AI_KEYWORDS_RE.search(pair):
                ai_hints.append(pair[:300])
        out.append(
            {
                "name": name,
                "image": image,
                "docker_id": c.get("DockerId", ""),
                "known_status": c.get("KnownStatus", ""),
                "ports": c.get("Ports", []),
                "ai_hints": ai_hints[:30],
            }
        )
    return out


def collect_cross_container_inventory(metadata: Dict[str, Any], scan_dirs: List[str], max_files: int) -> Dict[str, Any]:
    containers = metadata.get("containers", []) if isinstance(metadata.get("containers", []), list) else []
    process_lines = collect_process_inventory().get("lines", [])
    own_docker_id = str(metadata.get("container", {}).get("DockerId", ""))
    errors: List[str] = []

    pid_map, ns_errors = map_containers_by_mount_namespace(containers, process_lines, own_docker_id)
    errors.extend(ns_errors)

    if not pid_map:
        for c in containers:
            docker_id = str(c.get("DockerId", "")).strip()
            name = str(c.get("Name", "")).strip()
            if not docker_id or docker_id == own_docker_id:
                continue
            pid = find_pid_for_container(docker_id, process_lines)
            if pid:
                pid_map[name or docker_id[:12]] = pid
        if pid_map:
            errors.append("mount-namespace mapping found nothing; used cgroup/mountinfo fallback")

    container_rows: List[Dict[str, Any]] = []
    for c in containers:
        name = str(c.get("Name", "")).strip() or "unknown"
        pid = pid_map.get(name, "")
        if not pid:
            container_rows.append(
                {
                    "name": name,
                    "pid": "",
                    "root_prefix": "",
                    "model_files": [],
                    "ai_package_paths": [],
                    "errors": ["pid_not_found_via_proc_scan_or_cgroup_match"],
                }
            )
            continue

        root_prefix = f"/proc/{pid}/root"
        root = Path(root_prefix)
        row_errors: List[str] = []
        if not root.exists():
            row_errors.append("proc_root_not_accessible")

        file_inv = collect_files_from_root(root_prefix, scan_dirs, max_files)
        pkg_inv = collect_packages_from_root(root_prefix)
        row_errors.extend(file_inv.get("errors", []))
        row_errors.extend(pkg_inv.get("errors", []))

        container_rows.append(
            {
                "name": name,
                "pid": pid,
                "root_prefix": root_prefix,
                "model_files": file_inv.get("model_files", []),
                "ai_package_paths": pkg_inv.get("ai_package_paths", []),
                "errors": row_errors[:20],
            }
        )

    if not containers:
        errors.append("no sibling containers in metadata")

    return {
        "containers": container_rows,
        "errors": errors[:20],
    }


def summarize(report: Dict[str, Any], scoring_mode: str) -> Dict[str, Any]:
    cross = report.get("cross_container_inventory", {})
    cross_files = 0
    cross_pkgs = 0
    for c in cross.get("containers", []):
        cross_files += len(c.get("model_files", []))
        cross_pkgs += len(c.get("ai_package_paths", []))

    if scoring_mode == "strict_process_and_model_files":
        sig = {
            "process": len(report["process_inventory"].get("ai_hits", []))
            + len(report["process_inventory"].get("model_hits", [])),
            "files": len(report["file_inventory"].get("model_files", [])) + cross_files,
        }
        total = sum(sig.values())
        types = sum(1 for v in sig.values() if v > 0)
        if total >= 20 or types >= 2:
            conf = "high"
        elif total >= 8:
            conf = "medium"
        elif total > 0:
            conf = "low"
        else:
            conf = "none"
    else:
        sig = {
            "process": len(report["process_inventory"].get("ai_hits", [])) + len(report["process_inventory"].get("model_hits", [])),
            "packages": len(report["package_inventory"].get("ai_packages", [])) + cross_pkgs,
            "files": len(report["file_inventory"].get("model_files", [])) + cross_files,
            "env": len(report["env_inventory"].get("ai_hits", []))
            + len(report["env_inventory"].get("model_hits", []))
            + len(report["env_inventory"].get("domain_hits", [])),
            "network": len(report["network_inventory"].get("hits", [])),
            "containers": sum(len(c.get("ai_hints", [])) for c in report.get("per_container_inventory", [])),
        }
        total = sum(sig.values())
        types = sum(1 for v in sig.values() if v > 0)
        if total >= 20 or types >= 4:
            conf = "high"
        elif total >= 8 or types >= 3:
            conf = "medium"
        elif total > 0:
            conf = "low"
        else:
            conf = "none"

    return {
        "signal_groups": sig,
        "signal_count": total,
        "signal_type_count": types,
        "has_ai_related_content": total > 0,
        "confidence": conf,
        "container_count": len(report.get("per_container_inventory", [])),
        "scoring_mode": scoring_mode,
    }


def extract_top_level_context(metadata: Dict[str, Any]) -> Dict[str, Any]:
    task = metadata.get("task", {}) if isinstance(metadata.get("task", {}), dict) else {}
    container = metadata.get("container", {}) if isinstance(metadata.get("container", {}), dict) else {}
    task_arn = str(task.get("TaskARN", ""))
    cluster = str(task.get("Cluster", ""))
    region = ""
    account_id = ""

    if task_arn.startswith("arn:"):
        parts = task_arn.split(":")
        if len(parts) > 4:
            region = parts[3]
            account_id = parts[4]

    if not region:
        region = os.getenv("AWS_REGION", "") or os.getenv("AWS_DEFAULT_REGION", "")

    return {
        "account_id": account_id,
        "region": region,
        "task_arn": task_arn,
        "cluster": cluster,
        "container_name": str(container.get("Name", "")),
        "container_image": str(container.get("Image", "")),
    }


def build_compat_signal_lists(report: Dict[str, Any], scoring_mode: str) -> tuple[List[str], List[str]]:
    signals: List[str] = []
    cross_signals: List[str] = []

    proc = report.get("process_inventory", {})
    fil = report.get("file_inventory", {})

    signals.extend(proc.get("ai_hits", [])[:100])
    signals.extend(proc.get("model_hits", [])[:100])
    signals.extend([str(x.get("path", "")) for x in fil.get("model_files", [])[:100] if isinstance(x, dict)])

    if scoring_mode == "full":
        pkg = report.get("package_inventory", {})
        env = report.get("env_inventory", {})
        net = report.get("network_inventory", {})
        signals.extend(pkg.get("ai_packages", [])[:100])
        signals.extend(env.get("ai_hits", [])[:100])
        signals.extend(env.get("model_hits", [])[:100])
        signals.extend(env.get("domain_hits", [])[:100])
        signals.extend(net.get("hits", [])[:100])

    cross = report.get("cross_container_inventory", {})
    for c in cross.get("containers", []):
        name = c.get("name", "unknown")
        for mf in c.get("model_files", [])[:50]:
            if isinstance(mf, dict):
                path = str(mf.get("path", ""))
                if path:
                    cross_signals.append(f"{name}:model_file:{path}")
        if scoring_mode == "full":
            for ap in c.get("ai_package_paths", [])[:100]:
                cross_signals.append(f"{name}:ai_package_path:{ap}")

    return signals[:500], cross_signals[:500]


def write_report(report: Dict[str, Any], out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    task_arn = report.get("metadata", {}).get("task", {}).get("TaskARN", "")
    task_suffix = task_arn.split("/")[-1] if task_arn else socket.gethostname()
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    file_path = out_dir / f"ai_inventory_{task_suffix}_{ts}.json"
    file_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return file_path


def maybe_upload_s3(path: Path, bucket: str, prefix: str) -> str:
    if not bucket or boto3 is None:
        return ""
    key = f"{prefix.strip('/')}/{path.name}"
    s3 = boto3.client("s3")
    s3.upload_file(str(path), bucket, key)
    return f"s3://{bucket}/{key}"


def build_report(args: argparse.Namespace) -> Dict[str, Any]:
    metadata = get_ecs_metadata()
    cross_container_inventory = (
        collect_cross_container_inventory(metadata, args.scan_dirs, args.max_files)
        if args.cross_container_scan
        else {"containers": [], "errors": ["cross_container_scan_disabled"]}
    )

    report: Dict[str, Any] = {
        "scan_time": utc_now_iso(),
        "agent": "inventory_sidecar_agent",
        "metadata": metadata,
        "per_container_inventory": infer_per_container(metadata),
        "cross_container_inventory": cross_container_inventory,
        "process_inventory": collect_process_inventory(),
        "package_inventory": collect_packages(),
        "file_inventory": collect_files(args.scan_dirs, args.max_files),
        "env_inventory": collect_env(),
        "network_inventory": collect_network(),
    }
    context = extract_top_level_context(metadata)
    signals, cross_signals = build_compat_signal_lists(report, args.scoring_mode)
    report.update(context)
    report["signals"] = signals
    report["cross_container_signals"] = cross_signals
    report["summary"] = summarize(report, args.scoring_mode)
    return report


def main() -> int:
    args = parse_args()
    interval = max(args.interval_seconds, 30)

    while True:
        report = build_report(args)
        out_path = write_report(report, Path(args.output_dir))
        s3_uri = ""
        try:
            s3_uri = maybe_upload_s3(out_path, args.s3_bucket, args.s3_prefix)
        except Exception as exc:
            report.setdefault("errors", []).append(f"s3_upload_failed: {exc}")

        print(
            json.dumps(
                {
                    "time": report.get("scan_time"),
                    "output_json": str(out_path),
                    "s3_uri": s3_uri,
                    "summary": report.get("summary", {}),
                },
                indent=2,
            ),
            flush=True,
        )

        if args.once:
            break
        time.sleep(interval)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
