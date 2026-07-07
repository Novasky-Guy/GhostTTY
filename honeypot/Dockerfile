# GhostTTY honeypot image -- minimal, non-root, no build tools at runtime.
FROM python:3.12-slim AS base

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# Unprivileged account the honeypot runs as. It has no shell and no sudo.
RUN groupadd -r ghost && \
    useradd -r -g ghost -u 10001 -M -s /usr/sbin/nologin ghost

WORKDIR /app

COPY requirements.txt ./
RUN pip install -r requirements.txt

COPY ghosttty ./ghosttty

# Writable mount points (declared as volumes in compose). Everything else in
# the image is read-only at runtime.
RUN mkdir -p /data/logs /keys && chown -R ghost:ghost /data /keys

USER ghost

# Non-privileged listener; map host 22 -> 2222 in compose if you want port 22.
EXPOSE 2222

# Liveness: confirm the SSH port is in LISTEN state by reading /proc/net/tcp
# (0x08AE == 2222, state 0A == LISTEN). We deliberately do NOT open a socket,
# so the healthcheck never shows up as a bogus connection in the honeypot log.
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD python -c "import sys; d=open('/proc/net/tcp').read().splitlines()[1:]; \
        sys.exit(0 if any(l.split()[1].endswith('08AE') and l.split()[3]=='0A' for l in d) else 1)"

ENTRYPOINT ["python", "-m", "ghosttty"]
