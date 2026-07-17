#!/usr/bin/env python3
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def ensure_model_artifact() -> str:
    model_dir = Path("/models")
    model_dir.mkdir(parents=True, exist_ok=True)
    model_path = model_dir / "demo-tiny-model.gguf"
    if not model_path.exists():
        model_path.write_bytes(b"GGUF")
    return str(model_path)


def emit_log(event_type: str, message: str, extra: dict | None = None) -> None:
    payload = {
        "time": now_iso(),
        "event_type": event_type,
        "message": message,
    }
    if extra:
        payload.update(extra)
    print(json.dumps(payload), flush=True)


def main() -> int:
    model_path = ensure_model_artifact()
    emit_log(
        "startup",
        "container started for ai inference simulation",
        {
            "model_file": model_path,
            "packages_hint": "huggingface-hub, transformers, onnxruntime",
            "model_repo": "https://huggingface.co/openai-community/gpt2",
            "cloud_service_hint": "bedrock:InvokeModel",
        },
    )

    interval = int(os.getenv("LOG_INTERVAL_SECONDS", "20"))
    max_iters = int(os.getenv("MAX_ITERS", "30"))

    for i in range(max_iters):
        emit_log(
            "runtime",
            "processing inference request",
            {
                "iteration": i + 1,
                "framework": "transformers",
                "embedding_model": "sentence-transformers/all-MiniLM-L6-v2",
                "checkpoint": "/models/demo-tiny-model.gguf",
                "upstream": "huggingface.co",
            },
        )
        time.sleep(max(interval, 1))

    emit_log("shutdown", "finished ai inference simulation")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
