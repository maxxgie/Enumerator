FROM node:20-slim AS gui

WORKDIR /app/gui
COPY gui/package.json gui/package-lock.json ./
RUN npm ci
COPY gui/ ./
RUN npm run build

FROM python:3.13-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# System deps for cryptography + Playwright/Chromium
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential libssl-dev libffi-dev curl \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.lock .
RUN pip install --no-cache-dir -r requirements.lock \
    && playwright install --with-deps chromium

COPY scanner/ ./scanner/
COPY --from=gui /app/gui/dist ./gui/dist

# Non-root runtime user
RUN useradd --create-home --uid 10001 scanner \
    && mkdir -p /data && chown -R scanner:scanner /data /app
USER scanner

VOLUME ["/data"]
ENV SCANNER_DB=/data/scanner.db \
    SCANNER_REPORT_DIR=/data/reports

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "from scanner.core.db import Database; import os; \
db=Database(os.environ.get('SCANNER_DB','/data/scanner.db')); \
assert db.health_check()['healthy']; db.close()" || exit 1

ENTRYPOINT ["python", "-m", "scanner.main"]
# Default shows CLI help; serve the GUI with:
#   docker run -p 8091:8091 <image> gui --port 8091
CMD ["--help"]