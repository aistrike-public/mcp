FROM ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f AS uv

FROM python:3.14-slim-trixie@sha256:f184ac0582d6fbb935f7398493e0e2dc0a378afb0ee0ce9fe9cf42529e419f76 AS build
COPY --from=uv /uv /bin/uv
WORKDIR /app
COPY . .
RUN uv sync --locked --no-dev --no-editable --compile-bytecode --no-cache

FROM python:3.14-slim-trixie@sha256:f184ac0582d6fbb935f7398493e0e2dc0a378afb0ee0ce9fe9cf42529e419f76
RUN pip uninstall --yes --root-user-action=ignore pip
COPY --from=build /app/.venv /app/.venv
USER 65532:65532
ENTRYPOINT ["/app/.venv/bin/aistrike-mcp"]
