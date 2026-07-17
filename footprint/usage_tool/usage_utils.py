# Shared utility functions for AWS AI usage tracking

from datetime import datetime
import json

try:
    import boto3
    from botocore.exceptions import ClientError, EndpointConnectionError
    BOTO3_AVAILABLE = True
except ImportError:
    BOTO3_AVAILABLE = False
    ClientError = Exception
    EndpointConnectionError = Exception


def build_session(role_arn=None, external_id=None):
    """Build a boto3 session, optionally assuming a role via STS."""
    try:
        session = boto3.Session()
        
        if role_arn:
            sts = session.client("sts")
            assume_role_args = {
                "RoleArn": role_arn,
                "RoleSessionName": "aws-ai-usage-tracker",
            }
            if external_id:
                assume_role_args["ExternalId"] = external_id
            
            resp = sts.assume_role(**assume_role_args)
            credentials = resp["Credentials"]
            
            session = boto3.Session(
                aws_access_key_id=credentials["AccessKeyId"],
                aws_secret_access_key=credentials["SecretAccessKey"],
                aws_session_token=credentials["SessionToken"],
            )
        
        # Get account ID
        sts = session.client("sts")
        account_id = sts.get_caller_identity()["Account"]
        
        return session, account_id
    except Exception as e:
        print(f"  ERROR: Failed to build session: {e}")
        return None, None


def extract_principal_name(arn):
    """Extract friendly name from IAM ARN."""
    if not arn:
        return ""
    # arn:aws:iam::123456789012:user/john -> john
    # arn:aws:iam::123456789012:role/lambda-role -> lambda-role
    parts = arn.split("/")
    if len(parts) > 1:
        return parts[-1]
    return arn


def query_cloudwatch_logs(rows, session, service, start_time, end_time, account_id, regions=None):
    """Query CloudWatch Logs for AI service invocations."""
    from usage_config import SUPPORTED_SERVICES, SKIP_ERRORS
    
    if service not in SUPPORTED_SERVICES:
        return
    
    config = SUPPORTED_SERVICES[service]
    log_group = config["log_group"]
    
    try:
        logs = session.client("logs")
        
        # Query CloudWatch Logs Insights
        query_string = f"""
fields @timestamp, userIdentity.principalId, eventName, requestParameters, responseElements
| filter eventSource = '{service}'
| stats count() by userIdentity.principalId, eventName
"""
        
        response = logs.start_query(
            logGroupName=log_group,
            startTime=int(start_time.timestamp()),
            endTime=int(end_time.timestamp()),
            queryString=query_string,
        )
        
        query_id = response["queryId"]
        
        # Wait for query to complete
        import time
        while True:
            result = logs.get_query_results(queryId=query_id)
            if result["status"] == "Complete":
                break
            time.sleep(0.5)
        
        # Process results
        for record in result.get("results", []):
            try:
                row_dict = {field["field"]: field["value"] for field in record}
                timestamp = row_dict.get("@timestamp", "")
                principal = row_dict.get("userIdentity.principalId", "")
                
                rows.append({
                    "timestamp": timestamp,
                    "principal": principal,
                    "principal_name": extract_principal_name(principal),
                    "service": service,
                    "model_or_action": row_dict.get("eventName", ""),
                    "request_tokens": "",
                    "response_tokens": "",
                    "total_tokens": "",
                    "cost_usd": "",
                    "region": "",
                    "source_log": "CloudWatch Logs",
                })
            except Exception:
                continue
    
    except ClientError as e:
        if e.response["Error"]["Code"] not in SKIP_ERRORS:
            print(f"  CloudWatch error: {e}")
    except Exception as e:
        print(f"  ERROR querying CloudWatch: {e}")


def query_cloudtrail(rows, session, service, start_time, end_time, account_id, regions=None):
    """Query CloudTrail for AI service API calls."""
    from usage_config import CLOUDTRAIL_EVENTS, SKIP_ERRORS
    
    if service not in CLOUDTRAIL_EVENTS:
        return
    
    if not regions:
        regions = ["ap-south-1", "us-east-1", "us-west-2"]
    
    for region in regions:
      try:
        cloudtrail = session.client("cloudtrail", region_name=region)
        
        # Query CloudTrail for service events (no paginator, use direct call with MaxResults)
        for event_name in CLOUDTRAIL_EVENTS[service]:
            try:
                next_token = None
                while True:
                    kwargs = {
                        "LookupAttributes": [
                            {
                                "AttributeKey": "EventName",
                                "AttributeValue": event_name,
                            }
                        ],
                        "StartTime": start_time,
                        "EndTime": end_time,
                        "MaxResults": 50,
                    }
                    if next_token:
                        kwargs["NextToken"] = next_token
                    
                    response = cloudtrail.lookup_events(**kwargs)
                    
                    for event in response.get("Events", []):
                        try:
                            principal = event.get("Username", "")
                            cloud_event_data = json.loads(event.get("CloudTrailEvent", "{}"))
                            event_time = event.get("EventTime")
                            
                            # Extract token counts from CloudTrail responseElements
                            resp_elements = cloud_event_data.get("responseElements") or {}
                            req_elements = cloud_event_data.get("requestParameters") or {}
                            usage = resp_elements.get("usage", {})
                            input_tokens = usage.get("inputTokens", "")
                            output_tokens = usage.get("outputTokens", "")
                            total_tokens = usage.get("totalTokens", "")
                            
                            # Extract model from request
                            model = req_elements.get("modelId", event.get("EventName", ""))
                            
                            rows.append({
                                "timestamp": event_time.isoformat() if hasattr(event_time, "isoformat") else str(event_time or ""),
                                "principal": principal,
                                "principal_name": extract_principal_name(principal),
                                "service": service,
                                "model_or_action": model,
                                "request_tokens": str(input_tokens) if input_tokens != "" else "",
                                "response_tokens": str(output_tokens) if output_tokens != "" else "",
                                "total_tokens": str(total_tokens) if total_tokens != "" else "",
                                "cost_usd": calculate_cost(service, model, input_tokens, output_tokens),
                                "region": cloud_event_data.get("awsRegion", region),
                                "source_log": "CloudTrail",
                            })
                        except Exception as e:
                            print(f"    Error parsing event: {e}")
                            continue
                    
                    next_token = response.get("NextToken")
                    if not next_token:
                        break
                    
            except ClientError as e:
                if e.response["Error"]["Code"] not in SKIP_ERRORS:
                    print(f"    CloudTrail error for {event_name} in {region}: {e}")
      except Exception as e:
        print(f"  ERROR querying CloudTrail in {region}: {e}")


def calculate_cost(service, model, request_tokens, response_tokens):
    """Estimate cost based on tokens and pricing."""
    from usage_config import PRICING
    
    if service not in PRICING:
        return ""
    
    pricing_config = PRICING[service]
    
    if service == "bedrock" and model in pricing_config:
        model_pricing = pricing_config[model]
        input_cost = (int(request_tokens or 0) / 1_000_000) * model_pricing.get("input", 0)
        output_cost = (int(response_tokens or 0) / 1_000_000) * model_pricing.get("output", 0)
        return str(round(input_cost + output_cost, 6))
    
    return ""
