FROM python:3.14.11-slim@sha256:03d49e06b761277805c529646a538515c22d7b1e2240fc62b704b0e027a2ae2e AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PATH=/app/.venv/bin:$PATH
WORKDIR /app
FROM runtime AS deps
COPY --from=ghcr.io/astral-sh/uv:0.13.15 /uv /usr/local/bin/uv
COPY pyproject.toml uv.lock ./
COPY webcheck webcheck
RUN uv sync --frozen --no-default-groups --python /usr/local/bin/python --no-python-downloads
FROM runtime AS scanner
COPY --from=deps /app/.venv /app/.venv
COPY webcheck webcheck
RUN mkdir /ipc && chown 10002:10001 /ipc && chmod 0770 /ipc
USER 10002:10001
CMD ["python","-m","webcheck.relay"]
FROM runtime AS portal
COPY --from=deps /app/.venv /app/.venv
COPY agency agency
COPY webcheck webcheck
COPY manage.py ./
USER 10001:10001
CMD ["gunicorn","--bind=0.0.0.0:8000","--workers=2","--timeout=30","agency.wsgi:application"]
