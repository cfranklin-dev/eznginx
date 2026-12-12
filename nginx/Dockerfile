# eznginx nginx container: nginx supervised by the eznginx agent.
FROM nginx:stable-alpine

# python3 runs the agent (standard library only); tini is PID 1 and forwards signals.
RUN apk add --no-cache python3 tini \
    && addgroup -g 1500 eznginx-shared \
    # The tool owns all config: remove the stock site and the log symlinks to stdout,
    # so access logs land in the nginx-logs volume for the admin log viewer.
    && rm -f /etc/nginx/conf.d/default.conf /var/log/nginx/access.log /var/log/nginx/error.log \
    # Pre-create volume mount points so new named volumes get the right ownership.
    && mkdir -p /etc/eznginx/releases /etc/eznginx/certs /run/eznginx \
    && chown 1000:1500 /etc/eznginx/certs && chmod 2750 /etc/eznginx/certs \
    && chown 0:1500 /etc/eznginx/releases /run/eznginx \
    && chmod 2775 /etc/eznginx/releases && chmod 0750 /run/eznginx

COPY agent/agent.py /opt/eznginx/agent.py
COPY bootstrap/ /opt/eznginx/bootstrap/

ENV EZ_RELEASES_DIR=/etc/eznginx/releases \
    EZ_AGENT_SOCKET=/run/eznginx/agent.sock \
    EZ_AGENT_TOKEN_FILE=/run/secrets/agent_token \
    EZ_BOOTSTRAP_DIR=/opt/eznginx/bootstrap \
    EZ_HEALTH_PORT=8081 \
    EZ_SHARED_GID=1500 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD wget -q -O /dev/null http://127.0.0.1:8081/healthz || exit 1

ENTRYPOINT ["/sbin/tini", "--"]
CMD ["python3", "/opt/eznginx/agent.py"]
