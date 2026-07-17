FROM python:3.11-slim

WORKDIR /opt/ai_inventory

RUN set -eux; \
    for i in 1 2 3 4 5; do \
        apt-get -o Acquire::Retries=3 update && break || sleep 5; \
        if [ "$i" -eq 5 ]; then exit 1; fi; \
    done; \
    apt-get install -y --no-install-recommends procps iproute2 net-tools; \
    rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir boto3

COPY inventory_sidecar_agent.py /opt/ai_inventory/inventory_sidecar_agent.py

ENV PYTHONUNBUFFERED=1
ENV AI_INVENTORY_INTERVAL_SECONDS=300
ENV AI_INVENTORY_OUTPUT_DIR=/tmp/ai_inventory_reports
ENV AI_INVENTORY_S3_BUCKET=
ENV AI_INVENTORY_S3_PREFIX=ai-inventory
ENV AI_INVENTORY_SCORING_MODE=full

CMD ["python", "/opt/ai_inventory/inventory_sidecar_agent.py"]
