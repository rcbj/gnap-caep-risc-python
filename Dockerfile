# syntax=docker/dockerfile:1
# `docker build --target test` runs the suite in this image.
# The demo image below does not run it.
FROM python:3.11-slim AS test
# git fetches iya-pep. A fetch that fails is left failed; do not retry.
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY pyproject.toml README.md LICENSE VERSION ./
COPY src src
COPY tests tests
COPY scripts scripts
COPY demo/gnap.json demo/gnap.json
# A fetch that fails is left failed; do not retry.
RUN git clone --depth 1 --branch develop https://github.com/rcbj/iya-pep-python.git /tmp/iya-pep-python \
 && pip install --no-cache-dir /tmp/iya-pep-python \
 && pip install --no-cache-dir ".[dev]" && pytest

FROM python:3.11-slim AS build
# git fetches iya-pep. A fetch that fails is left failed; do not retry.
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY pyproject.toml README.md LICENSE VERSION ./
COPY src src
# A fetch that fails is left failed; do not retry.
RUN git clone --depth 1 --branch develop https://github.com/rcbj/iya-pep-python.git /tmp/iya-pep-python \
 && pip install --no-cache-dir /tmp/iya-pep-python \
 && pip install --no-cache-dir .

# The browser of `scripts/live_iya_sts.py --ui`. Only that run builds this
# stage (`--target ui-browser`). It is not the default image.
FROM mcr.microsoft.com/playwright/python:v1.65.2-noble AS ui-browser
RUN pip3 install --no-cache-dir --break-system-packages playwright==1.49.0
WORKDIR /ui
COPY scripts/live_ui_browser.py live_ui_browser.py
CMD ["python3", "/ui/live_ui_browser.py"]

FROM python:3.11-slim
# openssl issues the PEP key and, under product PKI trust, the client key.
RUN apt-get update && apt-get install -y --no-install-recommends openssl ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=build /usr/local /usr/local
COPY scripts scripts
# The demo, and with it tlsCa's file: demo/generated/idp-ca.pem, the iya-sts
# listener CA trust chain scripts/configure_iya_sts.py saved. The image trusts
# that iya-sts with no bind mount and no fetch. Rebuild after running the
# install script against a different iya-sts.
# .dockerignore admits that one file from demo/generated (never the client key
# or certificate). A COPY of the demo DIRECTORY succeeds with or without it,
# so a fresh clone and CI still build; naming the file, or a glob that
# matches nothing, fails the build in both builders.
COPY demo demo
COPY demo/entrypoint.sh /entrypoint.sh
RUN chmod 755 /entrypoint.sh
EXPOSE 3000
ENV PORT=3000
HEALTHCHECK --interval=15s --timeout=3s --start-period=20s \
  CMD python -c "import os,urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/healthz'%os.environ.get('PORT','3000')).read()" || exit 1
ENTRYPOINT ["/entrypoint.sh"]
CMD ["python", "demo/app.py"]
