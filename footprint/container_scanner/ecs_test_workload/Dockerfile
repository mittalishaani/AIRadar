FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY app.py /app/app.py

ENV PYTHONUNBUFFERED=1
ENV LOG_INTERVAL_SECONDS=20
ENV MAX_ITERS=30

CMD ["python", "/app/app.py"]
