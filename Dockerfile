# gatehouse container image: for `gatehouse serve` (Streamable HTTP) and `gatehouse listen`.
# stdio wrapping (`gatehouse run`) belongs next to the client, so it's normally installed
# with `uv tool install` rather than run from this image.
#
# Base images are pinned by digest (resolved 2026-11-29); dependencies are installed from
# uv.lock with hashes. Extras: http and sentinel (not classify: onnxruntime is large and
# the model is gated; not tui).

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS build
COPY --from=ghcr.io/astral-sh/uv:0.13.7@sha256:96f40d3904aad8d0bd010539001d36c8e2188b981e1334471a90c4a1d93bb490 /uv /bin/uv
WORKDIR /src
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY src ./src
RUN uv build --wheel --out-dir /dist \
 && uv export --frozen --no-dev --no-emit-project --extra http --extra sentinel \
      --format requirements.txt -o /dist/requirements.txt

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
LABEL org.opencontainers.image.source="https://github.com/danielguillaumont/gatehouse" \
      org.opencontainers.image.description="gatehouse: security proxy and SOC telemetry for MCP" \
      org.opencontainers.image.licenses="MIT"
RUN useradd --create-home --uid 10001 gatehouse
COPY --from=build /dist /tmp/dist
RUN pip install --no-cache-dir --require-hashes -r /tmp/dist/requirements.txt \
 && pip install --no-cache-dir --no-deps /tmp/dist/*.whl \
 && rm -rf /tmp/dist
USER gatehouse
ENV GATEHOUSE_HOME=/home/gatehouse/.gatehouse PYTHONUNBUFFERED=1
WORKDIR /home/gatehouse
EXPOSE 8848
ENTRYPOINT ["gatehouse"]
CMD ["--help"]
