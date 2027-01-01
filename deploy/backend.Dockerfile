ARG PYTHON_IMAGE=python:3.12-slim-trixie@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.9.30@sha256:538e0b39736e7feae937a65983e49d2ab75e1559d35041f9878b7b7e51de91e4
FROM ${UV_IMAGE} AS uv
FROM ${PYTHON_IMAGE} AS dependencies
COPY --from=uv /uv /bin/uv
WORKDIR /app
ENV UV_PYTHON_DOWNLOADS=never UV_NO_CACHE=1
COPY pyproject.toml uv.lock ./
ARG BUILDTRACE_IMAGE_PROFILE=production
RUN case "$BUILDTRACE_IMAGE_PROFILE" in \
      production) uv sync --locked --no-dev --no-install-project ;; \
      demonstration) uv sync --locked --no-default-groups --no-install-project \
        && .venv/bin/python -c 'from importlib.util import find_spec; assert not any(map(find_spec, ("PIL", "reportlab")))' ;; \
      *) exit 2 ;; \
    esac

FROM ${PYTHON_IMAGE}
ARG RELEASE_SHA
ARG BUILDTRACE_IMAGE_PROFILE=production
LABEL org.buildtrace.profile=${BUILDTRACE_IMAGE_PROFILE}
LABEL org.opencontainers.image.revision=${RELEASE_SHA}
WORKDIR /app
# Patch the Alpine portfolio runtime against the findings on the pinned base.
RUN if [ "$BUILDTRACE_IMAGE_PROFILE" = demonstration ] && [ -f /etc/alpine-release ]; then \
      apk add --no-cache --upgrade \
        'busybox>=1.38.0-r12' 'busybox-binsh>=1.38.0-r12' \
        'ssl_client>=1.38.0-r12' 'sqlite-libs>=3.54.1-r2'; \
    fi
# The runtime starts the locked virtual environment and never installs packages.
RUN python -m pip uninstall --yes pip
ENV PATH="/app/.venv/bin:$PATH" PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 HOME=/tmp
COPY --from=dependencies /app/.venv /app/.venv
COPY backend /app/backend
COPY alembic /app/alembic
COPY alembic.ini /app/
COPY deploy/container.py /app/deploy/container.py
USER 10001:10001
ENTRYPOINT ["python", "-m", "deploy.container"]
CMD ["api"]
