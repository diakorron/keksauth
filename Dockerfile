FROM node:22-alpine AS frontend-build
WORKDIR /frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM python:3.13-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    KEKSAUTH_PROJECT_ROOT=/app \
    FORWARDED_ALLOW_IPS=127.0.0.1

RUN groupadd --system keksauth && useradd --system --gid keksauth --create-home keksauth

WORKDIR /app
COPY backend/pyproject.toml ./backend/pyproject.toml
COPY backend/src ./backend/src
COPY backend/alembic ./backend/alembic
COPY backend/alembic.ini ./backend/alembic.ini
RUN pip install --no-cache-dir ./backend \
    && mkdir -p /app/keys \
    && chown -R keksauth:keksauth /app/keys

COPY --from=frontend-build --chown=keksauth:keksauth /frontend/dist ./frontend/dist

USER keksauth

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=3).read()"]
CMD ["sh", "-c", "cd /app/backend && alembic upgrade head && cd /app && exec uvicorn keksauth.main:app --host 0.0.0.0 --port 8000 --proxy-headers --forwarded-allow-ips \"${FORWARDED_ALLOW_IPS:-127.0.0.1}\" --limit-concurrency 64 --backlog 128"]
