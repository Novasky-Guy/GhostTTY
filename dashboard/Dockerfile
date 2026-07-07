# GhostTTY dashboard image -- read-only log viewer with geo map, runs unprivileged.
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN groupadd -r dash && \
    useradd -r -g dash -u 10002 -M -s /usr/sbin/nologin dash

WORKDIR /app
COPY requirements.txt ./
RUN pip install -r requirements.txt

COPY app.py geo.py ./
COPY geo/world.geo.json geo/centroids.csv ./geo/

# IP->country database (DB-IP Lite, CC BY 4.0) fetched at build time. If the
# build host has no egress the map degrades gracefully instead of failing.
RUN python -c "import urllib.request as u; u.urlretrieve('https://cdn.jsdelivr.net/npm/@ip-location-db/dbip-country/dbip-country-ipv4-num.csv','geo/ip2country.csv')" \
    || echo 'WARN: geo IP DB download failed; world map will be degraded'
RUN chown -R dash:dash /app/geo

USER dash
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD python -c "import urllib.request,sys; \
        sys.exit(0) if urllib.request.urlopen('http://127.0.0.1:8080/healthz',timeout=3).status==200 else sys.exit(1)"

ENTRYPOINT ["python", "app.py"]
