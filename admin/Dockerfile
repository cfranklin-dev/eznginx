# eznginx admin container: admin UI (:8000), auth portal (:9000), scheduler.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/opt/eznginx \
    EZ_AGENT_SOCKET=/run/eznginx/agent.sock \
    EZ_RELEASES_DIR=/etc/eznginx/releases \
    EZ_CERTS_DIR=/etc/eznginx/certs \
    EZ_DATA_DIR=/var/lib/eznginx

# Non-root user (uid 1000) in the shared group (gid 1500) used for the agent socket,
# release files and certificate keys.
RUN groupadd --gid 1500 eznginx-shared \
    && groupadd --gid 1000 eznginx \
    && useradd --uid 1000 --gid 1000 --groups eznginx-shared \
       --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin eznginx \
    # Pre-create volume mount points so new named volumes get the right ownership.
    && mkdir -p /var/lib/eznginx /etc/eznginx/certs /etc/eznginx/releases /run/eznginx \
    && chown 1000:1000 /var/lib/eznginx && chmod 0700 /var/lib/eznginx \
    && chown 1000:1500 /etc/eznginx/certs && chmod 2750 /etc/eznginx/certs

WORKDIR /opt/eznginx
COPY requirements.txt ./
RUN pip install --require-hashes --no-deps -r requirements.txt \
    && pip check
COPY supervisord.conf docker-entrypoint.sh ./
COPY migrations ./migrations
COPY eznginx ./eznginx

USER eznginx
EXPOSE 8000 9000
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3)"

# Runs migrations and first-run setup (prints the setup token), then supervisord.
CMD ["/opt/eznginx/docker-entrypoint.sh"]
