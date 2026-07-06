# ---- Build stage: install dependencies into an isolated prefix ----
FROM python:3.11.9-slim AS build

WORKDIR /build
COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt

# ---- Runtime stage: minimal, non-root, read-only friendly ----
FROM python:3.11.9-slim

# Create an unprivileged user to run the scanner.
RUN groupadd --gid 10001 shield \
    && useradd --uid 10001 --gid shield --no-create-home --shell /usr/sbin/nologin shield

COPY --from=build /install /usr/local
WORKDIR /app
COPY src/ /app/src/
COPY README.md LICENSE /app/

USER 10001

# Air-gapped by design: the scanner performs zero network calls.
ENTRYPOINT ["python", "-m", "src.main"]
CMD ["--help"]

LABEL org.opencontainers.image.title="ContainerShield" \
      org.opencontainers.image.description="Offline static security scanner for container configs" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.source="https://github.com/srini-cybersec/containershield"
