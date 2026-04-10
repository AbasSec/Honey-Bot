FROM python:3.10-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libc6-dev \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Expose ports for SSH, FTP, HTTP
EXPOSE 2222 2121 8080

# Environment variables for configuration
ENV DB_PATH=data/honeybot.db
ENV PAYLOAD_DIR=payloads/
ENV SSH_KEY_PATH=data/ssh_host_rsa_key
ENV PYTHONPATH=/app

CMD ["python", "-m", "src.main"]
