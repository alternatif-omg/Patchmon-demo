FROM python:3.11-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATCHMON_CONFIG=/etc/patchmon/config.yaml \
    PATCHMON_DB_PATH=/data/patchmon.db \
    PATCHMON_CACHE_DIR=/data/cache

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        openssl \
        dpkg \
        apt \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml config.example.yaml README.md ./
COPY src ./src
COPY scripts/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

RUN pip install --no-cache-dir --upgrade pip wheel \
    && pip install --no-cache-dir . \
    && chmod +x /usr/local/bin/docker-entrypoint.sh \
    && mkdir -p /etc/patchmon /data/cache

VOLUME ["/data"]
EXPOSE 8080 8443

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
