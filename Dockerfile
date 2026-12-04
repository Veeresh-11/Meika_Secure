FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && for package in python3-setuptools python3-pkg-resources; do \
        if dpkg-query -W -f='${Status}' "$package" 2>/dev/null | grep -qx 'install ok installed'; then \
            apt-get purge -y --auto-remove "$package"; \
        fi; \
    done \
    && for directory in /usr/lib/python3/dist-packages /usr/lib/python3.11/site-packages; do \
        if [ -d "$directory" ]; then \
            find "$directory" -maxdepth 1 \( -name setuptools -o -name 'setuptools-*.dist-info' -o -name pkg_resources \) -prune -exec rm -rf {} +; \
        fi; \
    done \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 meika \
    && useradd --system --uid 10001 --gid meika --home-dir /app meika

COPY requirements.txt ./requirements.txt
RUN python -m pip install --no-cache-dir --upgrade pip setuptools wheel \
    && python -m pip install --no-cache-dir -r requirements.txt \
    && for directory in /usr/local/lib/python3.11 /usr/lib/python3.11 /usr/lib/python3/dist-packages; do \
        if [ -d "$directory" ]; then \
            find "$directory" -type d \( -name 'setuptools-*.dist-info' ! -name 'setuptools-84.2.1.dist-info' \
                -o -name 'setuptools-*.egg-info' ! -name 'setuptools-84.2.1.egg-info' \) \
                -prune -exec rm -rf {} +; \
        fi; \
    done \
    && python -c "import importlib.metadata as m; v=[d.version for d in m.distributions(name='setuptools')]; print('setuptools distributions:', v); assert v == ['84.2.1']"

COPY --chown=meika:meika app ./app
COPY --chown=meika:meika scripts ./scripts
COPY --chown=meika:meika policies ./policies

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)" || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
