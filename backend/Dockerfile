# Passive Scan origin image. One artifact serves both the API (uvicorn) and the
# ARQ worker (`arq app.workers.worker.WorkerSettings`); the process is chosen in
# backend/docker-compose.yml. Runtime is a non-root user with no login shell.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

# Unprivileged user, created before the sources are copied so the dependency
# layer stays cacheable.
RUN useradd --no-create-home --uid 10001 --shell /usr/sbin/nologin appuser

WORKDIR /app

# Dependencies first: the image is rebuilt only when requirements.txt changes.
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Application code only: no tests, no .env, no secrets in the image.
# shared/ is bind-mounted read-only at runtime (schemas + rule dictionary).
COPY app ./app

USER appuser
EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
