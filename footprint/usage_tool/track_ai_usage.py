#!/usr/bin/env python3
"""
AWS AI Usage Tracker
====================
Tracks actual AI service usage by querying CloudWatch Logs and CloudTrail.
Shows WHO used WHAT AI service WHEN and HOW MUCH (tokens, invocations).

Usage:
    # Query last 24 hours of Bedrock usage
    python track_ai_usage.py

    # Query last 7 days
    python track_ai_usage.py --days 7

    # Specific services only
    python track_ai_usage.py --services bedrock sagemaker

    # Specific time range
    python track_ai_usage.py --start-time 2026-06-01T00:00:00Z --end-time 2026-06-05T23:59:59Z

    # Query CloudTrail instead of CloudWatch
    python track_ai_usage.py --source cloudtrail

    # Save CSV to a specific folder
    python track_ai_usage.py --output-dir C:\\reports

Output CSV columns:
    timestamp        – ISO-8601 timestamp of invocation
    principal        – IAM user/role ARN that made the call
    principal_name   – Friendly name of principal
    service          – AWS service (bedrock, sagemaker, comprehend, etc.)
    model_or_action  – Model name or API action
    request_tokens   – Input tokens (if available)
    response_tokens  – Output tokens (if available)
    total_tokens     – Total tokens used
    cost_usd         – Estimated cost (if calculable)
    region           – AWS region
    source_log       – CloudWatch Logs or CloudTrail

Requirements:
    pip install boto3
"""

import csv
import argparse
from datetime import datetime, timedelta, timezone
from pathlib import Path

from usage_config import OUTPUT_CSV, SUPPORTED_SERVICES, FIELDNAMES
from usage_utils import BOTO3_AVAILABLE, build_session, query_cloudwatch_logs, query_cloudtrail


###############################################################################
# MAIN TRACKING FUNCTION
###############################################################################

def track_usage(rows, session, account_id, services, start_time, end_time, source="cloudwatch", regions=None):
    """Query usage logs and populate rows."""
    
    if source == "cloudwatch":
        print("\n  Source: CloudWatch Logs")
        for service in services:
            print(f"    → {service}...", end=" ", flush=True)
            before = len(rows)
            try:
                query_cloudwatch_logs(rows, session, service, start_time, end_time, account_id, regions)
            except Exception as e:
                print(f"ERROR ({e})")
                continue
            found = len(rows) - before
            print(f"{found} invocations")
    
    elif source == "cloudtrail":
        print("\n  Source: CloudTrail")
        for service in services:
            print(f"    → {service}...", end=" ", flush=True)
            before = len(rows)
            try:
                query_cloudtrail(rows, session, service, start_time, end_time, account_id, regions)
            except Exception as e:
                print(f"ERROR ({e})")
                continue
            found = len(rows) - before
            print(f"{found} API calls")


###############################################################################
# MAIN
###############################################################################

def main():
    parser = argparse.ArgumentParser(
        description="Track actual AWS AI service usage from CloudWatch Logs or CloudTrail"
    )
    parser.add_argument("--role-arn",    default="", help="IAM role ARN to assume")
    parser.add_argument("--external-id", default="", help="External ID for role assumption")
    parser.add_argument("--days",        type=int, default=1, help="Days back to query (default: 1)")
    parser.add_argument("--start-time",  default="", help="ISO-8601 start time (overrides --days)")
    parser.add_argument("--end-time",    default="", help="ISO-8601 end time (default: now)")
    parser.add_argument("--services",    nargs="+", default=list(SUPPORTED_SERVICES.keys()),
                        help=f"Services to track: {', '.join(SUPPORTED_SERVICES.keys())}")
    parser.add_argument("--source",      choices=["cloudwatch", "cloudtrail"], default="cloudwatch",
                        help="Query source: CloudWatch Logs or CloudTrail")
    parser.add_argument("--regions",     nargs="+", default=["ap-south-1", "us-east-1", "us-west-2"],
                        help="AWS regions to query (default: ap-south-1 us-east-1 us-west-2)")
    parser.add_argument("--output",      default=OUTPUT_CSV, help="Output CSV file path")
    parser.add_argument("--output-dir",  default="", help="Directory to save CSV into (uses output filename)")
    args = parser.parse_args()

    # Parse time range
    if args.end_time:
        end_time = datetime.fromisoformat(args.end_time.replace("Z", "+00:00"))
    else:
        end_time = datetime.now(timezone.utc)
    
    if args.start_time:
        start_time = datetime.fromisoformat(args.start_time.replace("Z", "+00:00"))
    else:
        start_time = end_time - timedelta(days=args.days)
    
    rows = []

    print("\nAWS AI USAGE TRACKER")
    if not BOTO3_AVAILABLE:
        print("  ERROR: boto3 not installed.  Run:  pip install boto3")
    else:
        session, account_id = build_session(
            role_arn    = args.role_arn    or None,
            external_id = args.external_id or None,
        )
        if session:
            print(f"\n  Time range: {start_time.isoformat()} to {end_time.isoformat()}")
            print(f"  Regions: {', '.join(args.regions)}")
            track_usage(rows, session, account_id, args.services, start_time, end_time, args.source, args.regions)
            print(f"\n  Total invocations found: {len(rows)}")

    # ── OUTPUT ───────────────────────────────────────────────────────────────
    rows.sort(key=lambda x: x.get("timestamp", ""))
    out_path = Path(args.output)
    if args.output_dir:
        out_path = Path(args.output_dir) / out_path.name
    out_path.parent.mkdir(parents=True, exist_ok=True)

    with open(out_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)

    print(f"\n{'='*60}")
    print(f"  Total AWS AI invocations tracked: {len(rows)}")

    if rows:
        print(f"\n  Top AI services used:")
        from collections import Counter
        svc_counts = Counter(r.get("service") for r in rows)
        for svc, cnt in svc_counts.most_common(10):
            print(f"    {svc:<30} {cnt} invocations")
        
        print(f"\n  Top principals (users/roles):")
        principal_counts = Counter(r.get("principal_name") for r in rows)
        for principal, cnt in principal_counts.most_common(10):
            print(f"    {principal:<40} {cnt} invocations")

    print(f"\n  Output saved to: {out_path}")
    print("="*60)


if __name__ == "__main__":
    main()
