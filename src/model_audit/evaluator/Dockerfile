FROM ghcr.io/astral-sh/uv@sha256:3b7b60a81d3c57ef471703e5c83fd4aaa33abcd403596fb22ab07db85ae91347 AS uv
FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2 AS builder
COPY --from=uv /uv /bin/uv
WORKDIR /opt
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-build-isolation-package ecoji --no-dev --no-install-project --no-cache

FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2 AS worker
COPY --from=builder /opt/.venv /opt/.venv
ENV PATH="/opt/.venv/bin:$PATH" HOME=/tmp PYTHONDONTWRITEBYTECODE=1
WORKDIR /opt
COPY run.py .
USER 65532:65532
ENTRYPOINT ["python", "-I", "/opt/run.py"]
