#!/usr/bin/env python3
"""
Discover likely AI services running locally on a desktop machine.

What it checks:
1. Running processes with AI-related names
2. Docker containers with AI-related names/images (if Docker is installed)

No third-party packages required.
"""

from __future__ import annotations

import argparse
import csv
import os
import platform
import sqlite3
import shutil
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Tuple

AI_KEYWORDS = {
    "ollama",
    "lmstudio",
    "llama",
    "vllm",
    "text-generation-webui",
    "kobold",
    "stable-diffusion",
    "automatic1111",
    "comfyui",
    "invokeai",
    "whisper",
    "openvino",
    "onnxruntime",
    "tensorflow",
    "pytorch",
    "torchserve",
    "triton",
    "mistral",
    "qdrant",
    "milvus",
    "weaviate",
    "chroma",
    "langchain",
    "gpt4all",
    "jan",
    "anythingllm",
    "localai",
    "n8n",
}

AI_SIGNATURES = {
    "ollama": "Ollama",
    "lmstudio": "LM Studio",
    "llama": "LLaMA",
    "vllm": "vLLM",
    "text-generation-webui": "Text Generation WebUI",
    "kobold": "Kobold",
    "stable-diffusion": "Stable Diffusion",
    "automatic1111": "AUTOMATIC1111",
    "comfyui": "ComfyUI",
    "invokeai": "InvokeAI",
    "whisper": "Whisper",
    "openvino": "OpenVINO",
    "onnxruntime": "ONNX Runtime",
    "tensorflow": "TensorFlow",
    "pytorch": "PyTorch",
    "torchserve": "TorchServe",
    "triton": "NVIDIA Triton",
    "mistral": "Mistral",
    "qdrant": "Qdrant",
    "milvus": "Milvus",
    "weaviate": "Weaviate",
    "chroma": "Chroma",
    "langchain": "LangChain",
    "gpt4all": "GPT4All",
    "jan": "Jan",
    "anythingllm": "AnythingLLM",
    "localai": "LocalAI",
    "n8n": "n8n AI workflows",
}

MODEL_KEYWORDS = {
    "gpt": "OpenAI GPT",
    "chatgpt": "OpenAI ChatGPT",
    "claude": "Anthropic Claude",
    "gemini": "Google Gemini",
    "llama": "Meta Llama",
    "mistral": "Mistral",
    "nova": "Amazon Nova",
    "bedrock": "Amazon Bedrock",
    "copilot": "GitHub Copilot",
    "perplexity": "Perplexity",
    "deepseek": "DeepSeek",
    "qwen": "Qwen",
}

BROWSER_AI_DOMAIN_HINTS = {
    "chat.openai.com": "OpenAI ChatGPT",
    "claude.ai": "Anthropic Claude",
    "gemini.google.com": "Google Gemini",
    "copilot.microsoft.com": "Microsoft Copilot",
    "poe.com": "Poe",
    "perplexity.ai": "Perplexity",
    "console.aws.amazon.com": "AWS Console (Bedrock/Nova possible)",
    "studio.azure.ai": "Azure AI Studio",
    "huggingface.co": "Hugging Face",
    "openrouter.ai": "OpenRouter",
    "deepseek.com": "DeepSeek",
}


def run_cmd(command: List[str]) -> Tuple[bool, str]:
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            check=False,
            encoding="utf-8",
            errors="ignore",
        )
        if completed.returncode != 0:
            return False, (completed.stderr or completed.stdout).strip()
        return True, completed.stdout
    except FileNotFoundError:
        return False, "command not found"
    except Exception as exc:
        return False, str(exc)


def normalize(value: str) -> str:
    return (value or "").strip().lower()


def looks_ai_related(text: str) -> bool:
    hay = normalize(text)
    return any(keyword in hay for keyword in AI_KEYWORDS)


def detect_ai_tools(*texts: str) -> List[str]:
    found: List[str] = []
    for text in texts:
        hay = normalize(text)
        for keyword, display_name in AI_SIGNATURES.items():
            if keyword in hay and display_name not in found:
                found.append(display_name)
    return found


def detect_model_mentions(*texts: str) -> List[str]:
    found: List[str] = []
    for text in texts:
        hay = normalize(text)
        for keyword, display_name in MODEL_KEYWORDS.items():
            if keyword in hay and display_name not in found:
                found.append(display_name)
    return found


def detect_ai_domains(*texts: str) -> List[str]:
    found: List[str] = []
    for text in texts:
        hay = normalize(text)
        for domain, display_name in BROWSER_AI_DOMAIN_HINTS.items():
            if domain in hay and display_name not in found:
                found.append(display_name)
    return found


def copy_sqlite_safely(db_path: Path) -> str:
    with tempfile.NamedTemporaryFile(prefix="ai_hist_", suffix=".sqlite", delete=False) as tmp:
        temp_path = tmp.name
    shutil.copy2(str(db_path), temp_path)
    return temp_path


def webkit_to_iso(microseconds_from_1601: int) -> str:
    try:
        seconds = (int(microseconds_from_1601) / 1_000_000) - 11644473600
        return datetime.fromtimestamp(seconds, tz=timezone.utc).isoformat()
    except Exception:
        return ""


def unix_micro_to_iso(microseconds: int) -> str:
    try:
        seconds = int(microseconds) / 1_000_000
        return datetime.fromtimestamp(seconds, tz=timezone.utc).isoformat()
    except Exception:
        return ""


def parse_iso_utc(value: str) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except Exception:
        return None


def get_browser_history_sources() -> List[Dict[str, str]]:
    sources: List[Dict[str, str]] = []
    home = Path.home()

    if platform.system().lower().startswith("win"):
        local = os.getenv("LOCALAPPDATA", str(home / "AppData" / "Local"))
        roaming = os.getenv("APPDATA", str(home / "AppData" / "Roaming"))

        sources.extend(
            [
                {
                    "browser": "chrome",
                    "db": str(Path(local) / "Google" / "Chrome" / "User Data" / "Default" / "History"),
                },
                {
                    "browser": "edge",
                    "db": str(Path(local) / "Microsoft" / "Edge" / "User Data" / "Default" / "History"),
                },
                {
                    "browser": "brave",
                    "db": str(Path(local) / "BraveSoftware" / "Brave-Browser" / "User Data" / "Default" / "History"),
                },
                {
                    "browser": "opera",
                    "db": str(Path(roaming) / "Opera Software" / "Opera Stable" / "History"),
                },
                {
                    "browser": "vivaldi",
                    "db": str(Path(local) / "Vivaldi" / "User Data" / "Default" / "History"),
                },
                {
                    "browser": "arc",
                    "db": str(Path(local) / "Arc" / "User Data" / "Default" / "History"),
                },
            ]
        )

        firefox_profiles = Path(roaming) / "Mozilla" / "Firefox" / "Profiles"
        if firefox_profiles.exists():
            for prof in firefox_profiles.glob("*.default*"):
                sources.append({"browser": "firefox", "db": str(prof / "places.sqlite")})
    else:
        config_home = home / ".config"
        sources.extend(
            [
                {"browser": "chrome", "db": str(config_home / "google-chrome" / "Default" / "History")},
                {"browser": "edge", "db": str(config_home / "microsoft-edge" / "Default" / "History")},
                {"browser": "brave", "db": str(config_home / "BraveSoftware" / "Brave-Browser" / "Default" / "History")},
                {"browser": "opera", "db": str(config_home / "opera" / "Default" / "History")},
                {"browser": "vivaldi", "db": str(config_home / "vivaldi" / "Default" / "History")},
                {"browser": "arc", "db": str(config_home / "arc" / "Default" / "History")},
                {"browser": "chromium", "db": str(config_home / "chromium" / "Default" / "History")},
            ]
        )

        firefox_profiles = home / ".mozilla" / "firefox"
        if firefox_profiles.exists():
            for prof in firefox_profiles.glob("*.default*"):
                sources.append({"browser": "firefox", "db": str(prof / "places.sqlite")})

        # macOS-specific browsers
        if platform.system().lower() == "darwin":
            app_support = home / "Library" / "Application Support"
            sources.extend(
                [
                    {"browser": "safari", "db": str(home / "Library" / "Safari" / "History.db")},
                    {"browser": "opera", "db": str(app_support / "Opera" / "Default" / "History")},
                    {"browser": "vivaldi", "db": str(app_support / "Vivaldi" / "Default" / "History")},
                    {"browser": "arc", "db": str(app_support / "Arc" / "User Data" / "Default" / "History")},
                ]
            )

    return [s for s in sources if Path(s["db"]).exists()]


def query_history_chromium(browser: str, db_path: Path, limit: int) -> List[Dict[str, str]]:
    temp_db = copy_sqlite_safely(db_path)
    rows: List[Dict[str, str]] = []
    try:
        conn = sqlite3.connect(temp_db)
        cur = conn.cursor()
        cur.execute(
            """
            SELECT url, title, last_visit_time
            FROM urls
            WHERE (url IS NOT NULL AND url <> '')
            ORDER BY last_visit_time DESC
            LIMIT ?
            """,
            (limit,),
        )

        for url, title, last_visit_time in cur.fetchall():
            tools = detect_ai_domains(url or "", title or "")
            models = detect_model_mentions(url or "", title or "")
            if tools or models:
                rows.append(
                    {
                        "browser": browser,
                        "url": url or "",
                        "title": title or "",
                        "visited_at_utc": webkit_to_iso(last_visit_time or 0),
                        "detected_services": tools,
                        "detected_models": models,
                    }
                )
        conn.close()
    except Exception:
        pass
    finally:
        try:
            os.remove(temp_db)
        except OSError:
            pass
    return rows


def query_history_safari(db_path: Path, limit: int) -> List[Dict[str, str]]:
    """Query Safari history database (macOS only)."""
    temp_db = copy_sqlite_safely(db_path)
    rows: List[Dict[str, str]] = []
    try:
        conn = sqlite3.connect(temp_db)
        cur = conn.cursor()
        # Safari stores timestamps as "WebKit epoch" (seconds since 2001-01-01)
        cur.execute(
            """
            SELECT url, title, visit_time
            FROM history_items hi
            LEFT JOIN history_visits hv ON hi.id = hv.history_item
            WHERE (url IS NOT NULL AND url <> '')
            ORDER BY visit_time DESC
            LIMIT ?
            """,
            (limit,),
        )

        # Safari epoch: 2001-01-01 00:00:00 UTC
        safari_epoch_diff = 978307200  # seconds between Unix epoch and Safari epoch

        for url, title, visit_time in cur.fetchall():
            tools = detect_ai_domains(url or "", title or "")
            models = detect_model_mentions(url or "", title or "")
            if tools or models:
                # Convert Safari timestamp to ISO
                try:
                    unix_timestamp = (visit_time or 0) + safari_epoch_diff
                    iso_time = datetime.fromtimestamp(unix_timestamp, tz=timezone.utc).isoformat()
                except Exception:
                    iso_time = ""

                rows.append(
                    {
                        "browser": "safari",
                        "url": url or "",
                        "title": title or "",
                        "visited_at_utc": iso_time,
                        "detected_services": tools,
                        "detected_models": models,
                    }
                )
        conn.close()
    except Exception:
        pass
    finally:
        try:
            os.remove(temp_db)
        except OSError:
            pass
    return rows


def query_history_firefox(db_path: Path, limit: int) -> List[Dict[str, str]]:
    temp_db = copy_sqlite_safely(db_path)
    rows: List[Dict[str, str]] = []
    try:
        conn = sqlite3.connect(temp_db)
        cur = conn.cursor()
        cur.execute(
            """
            SELECT url, title, last_visit_date
            FROM moz_places
            WHERE (url IS NOT NULL AND url <> '')
            ORDER BY last_visit_date DESC
            LIMIT ?
            """,
            (limit,),
        )

        for url, title, last_visit_date in cur.fetchall():
            tools = detect_ai_domains(url or "", title or "")
            models = detect_model_mentions(url or "", title or "")
            if tools or models:
                rows.append(
                    {
                        "browser": "firefox",
                        "url": url or "",
                        "title": title or "",
                        "visited_at_utc": unix_micro_to_iso(last_visit_date or 0),
                        "detected_services": tools,
                        "detected_models": models,
                    }
                )
        conn.close()
    except Exception:
        pass
    finally:
        try:
            os.remove(temp_db)
        except OSError:
            pass
    return rows


def get_browser_ai_history(limit_per_browser: int = 400, days_back: int = 30) -> List[Dict[str, object]]:
    history_hits: List[Dict[str, object]] = []
    cutoff = datetime.now(timezone.utc) - timedelta(days=max(days_back, 0))

    def keep_in_window(hit: Dict[str, object]) -> bool:
        # If days_back is 0, keep all rows fetched.
        if days_back <= 0:
            return True
        visited = parse_iso_utc(str(hit.get("visited_at_utc", "")))
        if visited is None:
            return False
        return visited >= cutoff

    chromium_browsers = {"chrome", "edge", "brave", "opera", "vivaldi", "arc", "chromium"}

    for source in get_browser_history_sources():
        browser = source["browser"]
        db_path = Path(source["db"])

        if browser in chromium_browsers:
            hits = query_history_chromium(browser, db_path, limit_per_browser)
            history_hits.extend([hit for hit in hits if keep_in_window(hit)])
        elif browser == "firefox":
            hits = query_history_firefox(db_path, limit_per_browser)
            history_hits.extend([hit for hit in hits if keep_in_window(hit)])
        elif browser == "safari":
            hits = query_history_safari(db_path, limit_per_browser)
            history_hits.extend([hit for hit in hits if keep_in_window(hit)])

    return history_hits


def get_processes_windows() -> List[Dict[str, str]]:
    ok, out = run_cmd(["tasklist", "/V", "/FO", "CSV"])
    if not ok:
        return []

    rows: List[Dict[str, str]] = []
    reader = csv.DictReader(out.splitlines())
    for row in reader:
        rows.append(
            {
                "pid": row.get("PID", "").strip(),
                "name": row.get("Image Name", "").strip(),
                "window_title": row.get("Window Title", "").strip(),
                "cmd": "",
            }
        )
    return rows


def get_processes_unix() -> List[Dict[str, str]]:
    ok, out = run_cmd(["ps", "-eo", "pid=,comm=,args="])
    if not ok:
        return []

    rows: List[Dict[str, str]] = []
    for line in out.splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) < 2:
            continue
        pid = parts[0]
        name = parts[1]
        cmd = parts[2] if len(parts) > 2 else ""
        rows.append({"pid": pid, "name": name, "window_title": "", "cmd": cmd})
    return rows


def get_processes() -> List[Dict[str, str]]:
    if platform.system().lower().startswith("win"):
        return get_processes_windows()
    return get_processes_unix()


def get_docker_containers() -> List[Dict[str, str]]:
    if not shutil.which("docker"):
        return []

    ok, out = run_cmd(
        [
            "docker",
            "ps",
            "--format",
            "{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Ports}}",
        ]
    )
    if not ok:
        return []

    rows = []
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        rows.append(
            {
                "id": parts[0].strip(),
                "name": parts[1].strip(),
                "image": parts[2].strip(),
                "ports": parts[3].strip(),
            }
        )
    return rows


def build_report(days_back: int = 30) -> Dict[str, object]:
    processes = get_processes()
    containers = get_docker_containers()
    browser_hits = get_browser_ai_history(limit_per_browser=3000, days_back=days_back)

    ai_processes = []
    detected_tools = set()
    for proc in processes:
        name = proc.get("name", "")
        cmd = proc.get("cmd", "")
        title = proc.get("window_title", "")
        if looks_ai_related(name) or looks_ai_related(cmd) or looks_ai_related(title):
            tools = detect_ai_tools(name, cmd, title)
            detected_tools.update(tools)
            ai_processes.append(
                {
                    "pid": proc.get("pid", ""),
                    "name": name,
                    "window_title": title,
                    "cmd": cmd,
                    "detected_ai": tools,
                }
            )

    ai_containers = []
    for container in containers:
        name = container.get("name", "")
        image = container.get("image", "")
        if looks_ai_related(name) or looks_ai_related(image):
            tools = detect_ai_tools(name, image)
            detected_tools.update(tools)
            ai_containers.append(
                {
                    "id": container.get("id", ""),
                    "name": name,
                    "image": image,
                    "ports": container.get("ports", ""),
                    "detected_ai": tools,
                }
            )

    tool_counts = {tool: 0 for tool in detected_tools}
    for proc in ai_processes:
        for tool in proc.get("detected_ai", []):
            tool_counts[tool] = tool_counts.get(tool, 0) + 1
    for container in ai_containers:
        for tool in container.get("detected_ai", []):
            tool_counts[tool] = tool_counts.get(tool, 0) + 1

    browser_service_counts: Dict[str, int] = {}
    browser_model_counts: Dict[str, int] = {}
    for hit in browser_hits:
        for service in hit.get("detected_services", []):
            browser_service_counts[service] = browser_service_counts.get(service, 0) + 1
        for model in hit.get("detected_models", []):
            browser_model_counts[model] = browser_model_counts.get(model, 0) + 1

    report = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "hostname": platform.node(),
        "os": platform.platform(),
        "summary": {
            "total_processes": len(processes),
            "ai_like_processes": len(ai_processes),
            "docker_containers": len(containers),
            "ai_like_containers": len(ai_containers),
            "detected_ai_tools": sorted(tool_counts.keys()),
            "browser_ai_history_hits": len(browser_hits),
            "browser_history_days_back": days_back,
        },
        "detected_ai_tool_counts": dict(sorted(tool_counts.items(), key=lambda x: (-x[1], x[0]))),
        "browser_detected_service_counts": dict(sorted(browser_service_counts.items(), key=lambda x: (-x[1], x[0]))),
        "browser_detected_model_counts": dict(sorted(browser_model_counts.items(), key=lambda x: (-x[1], x[0]))),
        "ai_processes": ai_processes,
        "ai_containers": ai_containers,
        "browser_ai_history": sorted(browser_hits, key=lambda x: x.get("visited_at_utc", ""), reverse=True),
        "notes": [
            "Results are heuristic and keyword-based.",
            "Some AI apps may not include obvious names and can be missed.",
            "For Lex/Bedrock/cloud services, use CloudTrail-based tracking in usage_tool.",
        ],
    }

    return report


def print_human_summary(report: Dict[str, object]) -> None:
    summary = report.get("summary", {})
    print("\nLocal AI Service Discovery")
    print("=" * 50)
    print(f"Generated at (UTC): {report.get('generated_at_utc', '')}")
    print(f"Host: {report.get('hostname', '')}")
    print(f"OS: {report.get('os', '')}")
    print("-" * 50)
    print(f"AI-like processes:   {summary.get('ai_like_processes', 0)}")
    print(f"AI-like containers:  {summary.get('ai_like_containers', 0)}")
    print(f"Browser AI hits:     {summary.get('browser_ai_history_hits', 0)}")
    print(f"Browser days back:   {summary.get('browser_history_days_back', 0)}")

    detected = summary.get("detected_ai_tools", [])
    if detected:
        print("\nDetected AI tools/services:")
        for tool in detected:
            print(f"  - {tool}")

    tool_counts = report.get("detected_ai_tool_counts", {})
    if tool_counts:
        print("\nDetected AI count by signature:")
        for tool, count in list(tool_counts.items())[:20]:
            print(f"  {tool:<28} {count}")

    browser_services = report.get("browser_detected_service_counts", {})
    if browser_services:
        print("\nBrowser AI services used:")
        for service, count in list(browser_services.items())[:20]:
            print(f"  {service:<28} {count}")

    browser_models = report.get("browser_detected_model_counts", {})
    if browser_models:
        print("\nBrowser model mentions:")
        for model, count in list(browser_models.items())[:20]:
            print(f"  {model:<28} {count}")

    ai_processes = report.get("ai_processes", [])
    if ai_processes:
        print("\nTop AI-like processes:")
        for proc in ai_processes[:15]:
            tools = ", ".join(proc.get("detected_ai", [])) or "Unknown AI"
            print(f"  {proc.get('name', ''):<30} -> {tools}")

    ai_containers = report.get("ai_containers", [])
    if ai_containers:
        print("\nAI-like Docker containers:")
        for container in ai_containers[:15]:
            tools = ", ".join(container.get("detected_ai", [])) or "Unknown AI"
            print(
                f"  {container.get('name', '')} | {container.get('image', '')} | {tools}"
            )

def flatten_report_to_csv_rows(report: Dict[str, object]) -> List[Dict[str, str]]:
    rows: List[Dict[str, str]] = []
    scan_time = str(report.get("generated_at_utc", ""))
    host = str(report.get("hostname", ""))
    os_name = str(report.get("os", ""))

    for proc in report.get("ai_processes", []):
        rows.append(
            {
                "scan_time_utc": scan_time,
                "host": host,
                "os": os_name,
                "source": "process",
                "browser": "",
                "pid_or_id": str(proc.get("pid", "")),
                "name": str(proc.get("name", "")),
                "image_or_cmd": str(proc.get("cmd", "")),
                "detected_services": "|".join(proc.get("detected_ai", [])),
                "detected_models": "",
                "url": "",
                "title": str(proc.get("window_title", "")),
                "visited_at_utc": "",
            }
        )

    for container in report.get("ai_containers", []):
        rows.append(
            {
                "scan_time_utc": scan_time,
                "host": host,
                "os": os_name,
                "source": "container",
                "browser": "",
                "pid_or_id": str(container.get("id", "")),
                "name": str(container.get("name", "")),
                "image_or_cmd": str(container.get("image", "")),
                "detected_services": "|".join(container.get("detected_ai", [])),
                "detected_models": "",
                "url": "",
                "title": "",
                "visited_at_utc": "",
            }
        )

    for hit in report.get("browser_ai_history", []):
        rows.append(
            {
                "scan_time_utc": scan_time,
                "host": host,
                "os": os_name,
                "source": "browser_history",
                "browser": str(hit.get("browser", "")),
                "pid_or_id": "",
                "name": "",
                "image_or_cmd": "",
                "detected_services": "|".join(hit.get("detected_services", [])),
                "detected_models": "|".join(hit.get("detected_models", [])),
                "url": str(hit.get("url", "")),
                "title": str(hit.get("title", "")),
                "visited_at_utc": str(hit.get("visited_at_utc", "")),
            }
        )

    return rows


def write_csv_report(report: Dict[str, object], output_path: str) -> None:
    fieldnames = [
        "scan_time_utc",
        "host",
        "os",
        "source",
        "browser",
        "pid_or_id",
        "name",
        "image_or_cmd",
        "detected_services",
        "detected_models",
        "url",
        "title",
        "visited_at_utc",
    ]
    rows = flatten_report_to_csv_rows(report)

    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Discover likely AI services running locally on this desktop"
    )
    parser.add_argument(
        "--output",
        default="local_ai_discovery_report.csv",
        help="Output CSV path (default: local_ai_discovery_report.csv)",
    )
    parser.add_argument(
        "--days-back",
        type=int,
        default=30,
        help="How many days back to scan browser history (default: 30). Use 0 for all fetched records.",
    )
    args = parser.parse_args()

    report = build_report(days_back=args.days_back)
    print_human_summary(report)

    output_path = os.path.abspath(args.output)
    write_csv_report(report, output_path)

    print("\nSaved CSV report:")
    print(output_path)


if __name__ == "__main__":
    main()
