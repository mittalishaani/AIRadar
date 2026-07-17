#!/usr/bin/env python3
"""
Org-wide ECS sidecar inventory deployer.

Injects an AI inventory sidecar into ECS services across AWS accounts/regions,
registers new task-definition revisions, and forces service deployments.
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List

import boto3
from botocore.exceptions import ClientError

DEFAULT_ROLE_NAME = "AIInventorySidecarDeployerRole"
DEFAULT_CONTAINER_NAME = "ai-inventory-sidecar"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def chunked(items: List[str], size: int) -> Iterable[List[str]]:
    for i in range(0, len(items), size):
        yield items[i : i + size]


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Deploy AI inventory sidecar org-wide for ECS services")
    p.add_argument("--regions", nargs="+", required=True, help="AWS regions to process")
    p.add_argument("--sidecar-image", required=True, help="Full sidecar image URI in ECR")
    p.add_argument("--role-name", default=DEFAULT_ROLE_NAME, help="Member account role to assume")
    p.add_argument("--accounts", nargs="*", default=[], help="Optional explicit account IDs")
    p.add_argument("--profile", default="", help="Optional AWS profile for management account")
    p.add_argument("--external-id", default="", help="Optional external ID for role assumption")
    p.add_argument("--org-scan", action="store_true", help="Discover member accounts via AWS Organizations")
    p.add_argument("--cluster-filter", default="", help="Optional substring filter for cluster ARN/name")
    p.add_argument("--service-filter", default="", help="Optional substring filter for ECS service name")
    p.add_argument("--sidecar-name", default=DEFAULT_CONTAINER_NAME, help="Injected sidecar container name")
    p.add_argument("--report-s3-bucket", default="", help="Optional S3 bucket for sidecar report upload")
    p.add_argument("--report-s3-prefix", default="ai-inventory", help="Optional S3 prefix for reports")
    p.add_argument("--interval-seconds", type=int, default=300, help="Sidecar inventory interval seconds")
    p.add_argument(
        "--scoring-mode",
        choices=["full", "strict_process_and_model_files"],
        default="full",
        help="Scoring mode passed to sidecar as AI_INVENTORY_SCORING_MODE.",
    )
    p.add_argument(
        "--task-role-arn",
        default="",
        help="Optional override for taskRoleArn on registered task definitions. Use this to ensure sidecar S3 upload permissions.",
    )
    p.add_argument(
        "--enable-pid-sharing",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Force pidMode=task on registered task definitions, required for the sidecar's "
        "cross-container scan to see sibling processes. Note this also lets every container "
        "in the task see/ptrace every other container's processes -- fine for a sandbox, "
        "worth knowing before doing this on shared/multi-tenant tasks.",
    )
    p.add_argument("--dry-run", action="store_true", help="Plan only; do not update services")
    p.add_argument("--output-json", default="orgwide_sidecar_deploy_report.json", help="Output report path")
    return p.parse_args()


def build_base_session(profile: str) -> boto3.Session:
    return boto3.Session(profile_name=profile) if profile else boto3.Session()


def caller_account_id(session: boto3.Session) -> str:
    return session.client("sts").get_caller_identity()["Account"]


def list_org_accounts(session: boto3.Session) -> List[str]:
    org = session.client("organizations")
    out: List[str] = []
    paginator = org.get_paginator("list_accounts")
    for page in paginator.paginate():
        for acct in page.get("Accounts", []):
            if acct.get("Status") == "ACTIVE" and acct.get("Id"):
                out.append(acct["Id"])
    return sorted(set(out))


def assume_member_session(base: boto3.Session, account_id: str, role_name: str, external_id: str) -> boto3.Session:
    sts = base.client("sts")
    role_arn = f"arn:aws:iam::{account_id}:role/{role_name}"
    kwargs: Dict[str, Any] = {
        "RoleArn": role_arn,
        "RoleSessionName": "OrgwideAIInventorySidecarDeploy",
    }
    if external_id:
        kwargs["ExternalId"] = external_id
    creds = sts.assume_role(**kwargs)["Credentials"]
    return boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
    )


def list_clusters(ecs, cluster_filter: str) -> List[str]:
    out: List[str] = []
    paginator = ecs.get_paginator("list_clusters")
    for page in paginator.paginate():
        for arn in page.get("clusterArns", []):
            if cluster_filter and cluster_filter.lower() not in arn.lower():
                continue
            out.append(arn)
    return out


def list_services(ecs, cluster_arn: str, service_filter: str) -> List[str]:
    out: List[str] = []
    paginator = ecs.get_paginator("list_services")
    for page in paginator.paginate(cluster=cluster_arn):
        for arn in page.get("serviceArns", []):
            if service_filter and service_filter.lower() not in arn.lower():
                continue
            out.append(arn)
    return out


def build_sidecar_container(
    sidecar_name: str,
    sidecar_image: str,
    region: str,
    report_s3_bucket: str,
    report_s3_prefix: str,
    interval_seconds: int,
    scoring_mode: str,
    log_group: str,
) -> Dict[str, Any]:
    env = [
        {"name": "AI_INVENTORY_INTERVAL_SECONDS", "value": str(max(interval_seconds, 30))},
        {"name": "AI_INVENTORY_OUTPUT_DIR", "value": "/tmp/ai_inventory_reports"},
        {"name": "AI_INVENTORY_SCORING_MODE", "value": scoring_mode},
    ]
    if report_s3_bucket:
        env.extend(
            [
                {"name": "AI_INVENTORY_S3_BUCKET", "value": report_s3_bucket},
                {"name": "AI_INVENTORY_S3_PREFIX", "value": report_s3_prefix},
            ]
        )

    return {
        "name": sidecar_name,
        "image": sidecar_image,
        "essential": False,
        "cpu": 64,
        "memory": 128,
        "environment": env,
        # Required for /proc/<pid>/root traversal into sibling containers
        # when the task shares a PID namespace (pidMode=task).
        "linuxParameters": {"capabilities": {"add": ["SYS_PTRACE"]}},
        "logConfiguration": {
            "logDriver": "awslogs",
            "options": {
                "awslogs-group": log_group,
                "awslogs-region": region,
                "awslogs-stream-prefix": sidecar_name,
            },
        },
    }


def extract_register_payload(task_def: Dict[str, Any]) -> Dict[str, Any]:
    keys = [
        "family",
        "taskRoleArn",
        "executionRoleArn",
        "networkMode",
        "volumes",
        "placementConstraints",
        "requiresCompatibilities",
        "cpu",
        "memory",
        "pidMode",
        "ipcMode",
        "proxyConfiguration",
        "inferenceAccelerators",
        "ephemeralStorage",
        "runtimePlatform",
    ]
    payload = {k: task_def[k] for k in keys if k in task_def and task_def[k] is not None}
    payload["containerDefinitions"] = task_def.get("containerDefinitions", [])
    return payload


def register_with_sidecar(
    ecs,
    task_def_arn: str,
    sidecar_name: str,
    sidecar_image: str,
    region: str,
    report_s3_bucket: str,
    report_s3_prefix: str,
    interval_seconds: int,
    scoring_mode: str,
    enable_pid_sharing: bool,
    task_role_arn: str,
) -> Dict[str, Any]:
    td = ecs.describe_task_definition(taskDefinition=task_def_arn)["taskDefinition"]
    existing = td.get("containerDefinitions", [])

    first_logs = ""
    for c in existing:
        opts = c.get("logConfiguration", {}).get("options", {})
        if opts.get("awslogs-group"):
            first_logs = opts["awslogs-group"]
            break
    log_group = first_logs or f"/ecs/{td.get('family', 'ai-inventory')}-inventory-sidecar"

    sidecar_def = build_sidecar_container(
        sidecar_name=sidecar_name,
        sidecar_image=sidecar_image,
        region=region,
        report_s3_bucket=report_s3_bucket,
        report_s3_prefix=report_s3_prefix,
        interval_seconds=interval_seconds,
        scoring_mode=scoring_mode,
        log_group=log_group,
    )

    target_env = {
        e.get("name", ""): e.get("value", "")
        for e in sidecar_def.get("environment", [])
        if isinstance(e, dict)
    }

    sidecar_index = -1
    for i, c in enumerate(existing):
        if c.get("name") == sidecar_name:
            sidecar_index = i
            break

    role_change_needed = bool(task_role_arn and td.get("taskRoleArn") != task_role_arn)

    if sidecar_index >= 0:
        current = existing[sidecar_index]
        current_env = {
            e.get("name", ""): e.get("value", "")
            for e in current.get("environment", [])
            if isinstance(e, dict)
        }
        current_logs = current.get("logConfiguration", {}).get("options", {})
        target_logs = sidecar_def.get("logConfiguration", {}).get("options", {})
        current_caps = current.get("linuxParameters", {})
        target_caps = sidecar_def.get("linuxParameters", {})

        # If sidecar already matches target image + key env/log/capability options,
        # taskRoleArn is already what we need, and pidMode is what we need,
        # no new revision is needed.
        pid_mode_ok = (not enable_pid_sharing) or td.get("pidMode") == "task"
        if (
            current.get("image") == sidecar_image
            and current_env == target_env
            and current_logs == target_logs
            and current_caps == target_caps
            and pid_mode_ok
            and not role_change_needed
        ):
            return {
                "already_present": True,
                "updated_existing": False,
                "new_task_definition_arn": td.get("taskDefinitionArn", task_def_arn),
            }

        existing[sidecar_index] = sidecar_def
    else:
        existing = existing + [sidecar_def]

    payload = extract_register_payload(td)
    payload["containerDefinitions"] = existing
    if enable_pid_sharing:
        # Sibling /proc/<pid>/root traversal depends on a shared PID namespace.
        # Only valid value on Fargate Linux; not supported for Windows containers.
        payload["pidMode"] = "task"
    if task_role_arn:
        payload["taskRoleArn"] = task_role_arn

    reg = ecs.register_task_definition(**payload)["taskDefinition"]
    return {
        "already_present": False,
        "updated_existing": sidecar_index >= 0,
        "new_task_definition_arn": reg.get("taskDefinitionArn", ""),
        "family": reg.get("family", ""),
        "revision": reg.get("revision", 0),
    }


def deploy_account_region(account_id: str, region: str, session: boto3.Session, args: argparse.Namespace) -> Dict[str, Any]:
    ecs = session.client("ecs", region_name=region)
    result: Dict[str, Any] = {
        "account_id": account_id,
        "region": region,
        "clusters": [],
        "error": "",
    }

    try:
        clusters = list_clusters(ecs, args.cluster_filter)
        for cluster_arn in clusters:
            cluster_result: Dict[str, Any] = {
                "cluster_arn": cluster_arn,
                "services": [],
            }
            service_arns = list_services(ecs, cluster_arn, args.service_filter)
            for part in chunked(service_arns, 10):
                if not part:
                    continue
                desc = ecs.describe_services(cluster=cluster_arn, services=part)
                for svc in desc.get("services", []):
                    svc_arn = svc.get("serviceArn", "")
                    svc_name = svc.get("serviceName", "")
                    td_arn = svc.get("taskDefinition", "")
                    service_row: Dict[str, Any] = {
                        "service_arn": svc_arn,
                        "service_name": svc_name,
                        "previous_task_definition": td_arn,
                        "status": "",
                        "new_task_definition": "",
                        "error": "",
                    }
                    if not td_arn:
                        service_row["status"] = "skipped_no_task_definition"
                        cluster_result["services"].append(service_row)
                        continue

                    try:
                        reg = register_with_sidecar(
                            ecs,
                            task_def_arn=td_arn,
                            sidecar_name=args.sidecar_name,
                            sidecar_image=args.sidecar_image,
                            region=region,
                            report_s3_bucket=args.report_s3_bucket,
                            report_s3_prefix=args.report_s3_prefix,
                            interval_seconds=args.interval_seconds,
                            scoring_mode=args.scoring_mode,
                            enable_pid_sharing=args.enable_pid_sharing,
                            task_role_arn=args.task_role_arn,
                        )
                        service_row["new_task_definition"] = reg.get("new_task_definition_arn", td_arn)
                        if reg.get("already_present"):
                            service_row["status"] = "already_present"
                        elif args.dry_run:
                            service_row["status"] = "planned_update_existing_sidecar" if reg.get("updated_existing") else "planned"
                        else:
                            ecs.update_service(
                                cluster=cluster_arn,
                                service=svc_name,
                                taskDefinition=service_row["new_task_definition"],
                                forceNewDeployment=True,
                            )
                            service_row["status"] = "updated_existing_sidecar" if reg.get("updated_existing") else "updated"
                    except ClientError as exc:
                        service_row["status"] = "error"
                        service_row["error"] = str(exc)

                    cluster_result["services"].append(service_row)

            result["clusters"].append(cluster_result)

    except ClientError as exc:
        result["error"] = str(exc)

    return result


def summarize(report: Dict[str, Any]) -> Dict[str, int]:
    updated = 0
    planned = 0
    already = 0
    errors = 0
    total_services = 0
    updated_existing_sidecar = 0
    planned_update_existing_sidecar = 0

    for ar in report.get("results", []):
        for cluster in ar.get("clusters", []):
            for svc in cluster.get("services", []):
                total_services += 1
                status = svc.get("status", "")
                if status == "updated":
                    updated += 1
                elif status == "planned":
                    planned += 1
                elif status == "updated_existing_sidecar":
                    updated_existing_sidecar += 1
                elif status == "planned_update_existing_sidecar":
                    planned_update_existing_sidecar += 1
                elif status == "already_present":
                    already += 1
                elif status == "error":
                    errors += 1

    return {
        "total_services": total_services,
        "updated": updated,
        "planned": planned,
        "updated_existing_sidecar": updated_existing_sidecar,
        "planned_update_existing_sidecar": planned_update_existing_sidecar,
        "already_present": already,
        "errors": errors,
    }


def main() -> int:
    args = parse_args()
    base = build_base_session(args.profile)
    mgmt_account = caller_account_id(base)

    if args.accounts:
        accounts = sorted(set(args.accounts))
    elif args.org_scan:
        accounts = list_org_accounts(base)
    else:
        accounts = [mgmt_account]

    report: Dict[str, Any] = {
        "scan_time": utc_now_iso(),
        "management_account": mgmt_account,
        "accounts": accounts,
        "regions": args.regions,
        "dry_run": bool(args.dry_run),
        "sidecar": {
            "name": args.sidecar_name,
            "image": args.sidecar_image,
            "report_s3_bucket": args.report_s3_bucket,
            "report_s3_prefix": args.report_s3_prefix,
            "interval_seconds": args.interval_seconds,
            "scoring_mode": args.scoring_mode,
            "task_role_arn": args.task_role_arn,
        },
        "results": [],
    }

    for account_id in accounts:
        try:
            if account_id == mgmt_account and not args.org_scan and not args.accounts:
                member_session = base
            elif account_id == mgmt_account and args.accounts and args.role_name == DEFAULT_ROLE_NAME:
                member_session = base
            else:
                member_session = assume_member_session(base, account_id, args.role_name, args.external_id)

            for region in args.regions:
                report["results"].append(deploy_account_region(account_id, region, member_session, args))

        except ClientError as exc:
            report["results"].append(
                {
                    "account_id": account_id,
                    "region": "",
                    "clusters": [],
                    "error": str(exc),
                }
            )

    report["summary"] = summarize(report)

    out = Path(args.output_json)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps({"output_json": str(out), "summary": report["summary"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
