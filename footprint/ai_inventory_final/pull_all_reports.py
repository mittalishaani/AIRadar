#!/usr/bin/env python3
"""Download latest AI inventory report per ECS service from S3."""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, Tuple

import boto3


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Pull latest report per ECS service")
    p.add_argument("--bucket", required=True, help="S3 bucket containing reports")
    p.add_argument("--prefix", default="ai-inventory/", help="S3 key prefix")
    p.add_argument("--region", default="us-east-1", help="AWS region for S3 client")
    p.add_argument(
        "--since-hours",
        type=float,
        default=24.0,
        help="Only consider S3 objects modified within the last N hours (default: 24)",
    )
    p.add_argument(
        "--max-read",
        type=int,
        default=500,
        help="Maximum number of newest objects to download/inspect after filtering (default: 500)",
    )
    p.add_argument(
        "--include-unknown",
        action="store_true",
        help="Include reports missing metadata.task.Cluster/ServiceName (default: skip)",
    )
    p.add_argument(
        "--output-dir",
        default=str(Path(__file__).resolve().parent / "reports"),
        help="Directory where reports are downloaded",
    )
    return p.parse_args()


def list_all_objects(s3, bucket: str, prefix: str):
    token = None
    while True:
        kwargs = {"Bucket": bucket, "Prefix": prefix}
        if token:
            kwargs["ContinuationToken"] = token
        page = s3.list_objects_v2(**kwargs)
        for obj in page.get("Contents", []):
            yield obj
        if not page.get("IsTruncated"):
            break
        token = page.get("NextContinuationToken")


def main() -> int:
    args = parse_args()
    s3 = boto3.client("s3", region_name=args.region)
    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    objects = list(list_all_objects(s3, args.bucket, args.prefix))
    if not objects:
        print(f"No objects found in s3://{args.bucket}/{args.prefix}")
        return 1

    objects.sort(key=lambda o: o.get("LastModified"), reverse=True)

    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(hours=max(args.since_hours, 0))
    recent_objects = [o for o in objects if o.get("LastModified") and o["LastModified"] >= cutoff]
    if not recent_objects:
        print(
            f"No objects found within last {args.since_hours} hour(s) in "
            f"s3://{args.bucket}/{args.prefix}"
        )
        return 1

    inspect_objects = recent_objects[: max(args.max_read, 1)]
    latest_per_service: Dict[Tuple[str, str], Tuple[str, bytes]] = {}
    skipped_unknown = 0

    for obj in inspect_objects:
        key = obj["Key"]
        body = s3.get_object(Bucket=args.bucket, Key=key)["Body"].read()
        try:
            report = json.loads(body.decode("utf-8"))
        except Exception:
            continue

        task = (report.get("metadata") or {}).get("task") or {}
        raw_cluster = str(task.get("Cluster", "")).strip()
        service = str(task.get("ServiceName", "")).strip()
        if raw_cluster:
            cluster = raw_cluster.split("/")[-1]
        else:
            cluster = ""

        if not args.include_unknown and (not cluster or not service):
            skipped_unknown += 1
            continue

        if not cluster:
            cluster = "unknown-cluster"
        if not service:
            service = "unknown-service"
        k = (cluster, service)
        if k in latest_per_service:
            continue
        latest_per_service[k] = (key, body)

    if not latest_per_service:
        print("No valid JSON inventory reports found.")
        return 1

    for (cluster, service), (key, body) in sorted(latest_per_service.items()):
        out_path = out_dir / Path(key).name
        out_path.write_bytes(body)
        print(f"{cluster} | {service} -> {out_path}")

    print(
        f"Scanned {len(inspect_objects)} object(s) from the newest "
        f"{len(recent_objects)} in the {args.since_hours}-hour window"
    )
    if skipped_unknown:
        print(f"Skipped {skipped_unknown} report(s) with missing cluster/service metadata")
    print(f"Downloaded {len(latest_per_service)} report(s) into {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
