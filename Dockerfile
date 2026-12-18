# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS build
COPY dist/*.whl /dist/
RUN set -eu; set -- /dist/fairwarn-*-py3-none-any.whl; \
    test "$#" = 1 && test -f "$1" && \
    python -m venv /opt/fairwarn && \
    /opt/fairwarn/bin/pip install --no-cache-dir "$1" && \
    python -m compileall -q /opt/fairwarn && \
    /opt/fairwarn/bin/pip uninstall -y pip

FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS build-pdf
COPY dist/*.whl /dist/
RUN set -eu; set -- /dist/fairwarn-*-py3-none-any.whl; \
    test "$#" = 1 && test -f "$1" && \
    python -m venv /opt/fairwarn && \
    /opt/fairwarn/bin/pip install --no-cache-dir "$1[pdf]" && \
    python -m compileall -q /opt/fairwarn && \
    /opt/fairwarn/bin/pip uninstall -y pip

FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7 AS runtime
ARG VERSION
ARG REVISION
RUN test -n "$VERSION" && test -n "$REVISION" && \
    apt-get update && DEBIAN_FRONTEND=noninteractive apt-get upgrade --no-install-recommends -y && \
    rm -rf /var/lib/apt/lists/* && \
    groupadd --system --gid 10001 fairwarn && \
    useradd --system --uid 10001 --gid 10001 --no-create-home --home-dir /tmp --shell /usr/sbin/nologin fairwarn && \
    install -d -o 10001 -g 10001 -m 0755 /work && \
    python -m pip uninstall -y pip && \
    rm -rf /usr/local/lib/python3.13/ensurepip && \
    rm -f /usr/local/bin/pip /usr/local/bin/pip3 /usr/local/bin/pip3.13
ENV PATH=/opt/fairwarn/bin:$PATH PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp XDG_CACHE_HOME=/tmp
LABEL org.opencontainers.image.source="https://github.com/Fairwarn/fairwarn" \
      org.opencontainers.image.revision="$REVISION" \
      org.opencontainers.image.version="$VERSION" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later" \
      org.opencontainers.image.title="Fairwarn" \
      org.opencontainers.image.description="Passive website checks and reports" \
      org.opencontainers.image.url="https://fairwarn.org"
WORKDIR /work
USER 10001:10001
ENTRYPOINT ["fairwarn"]
CMD ["--help"]

FROM runtime AS pdf
USER root
RUN apt-get update && apt-get install --no-install-recommends -y \
    libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz0b libharfbuzz-subset0 fonts-dejavu-core fontconfig && \
    fc-cache -f && rm -rf /var/lib/apt/lists/*
COPY --from=build-pdf /opt/fairwarn /opt/fairwarn
USER 10001:10001

FROM runtime AS core
COPY --from=build /opt/fairwarn /opt/fairwarn
