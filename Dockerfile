# OpenRelik worker: Volatility 3 memory analysis.
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

# Build/runtime deps. yara-python and capstone ship wheels for common platforms;
# build-essential is a safety net for source builds on other architectures.
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /openrelik

# Python dependencies. We install the Volatility analysis extras explicitly
# (yara-python, capstone, pycryptodome, pefile) which several plugins need
# (malfind, yarascan, ...), while avoiding the compiled leechcorepyc dep pulled
# in by volatility3[full].
RUN pip install --no-cache-dir \
    "celery[redis]>=5.4.0,<6.0.0" \
    "openrelik-worker-common>=0.17.0" \
    "volatility3>=2.28.0" \
    "yara-python>=4.5.1,<5" \
    "capstone>=5.0.3,<6" \
    "pycryptodome>=3.21.0,<4" \
    "pefile>=2024.8.26"

# Volatility symbol/cache location (writable).
ENV HOME=/openrelik

# Copy the worker source.
COPY . ./

# Default command; overridden by docker-compose to set the queue name.
CMD ["celery", "--app=src.app", "worker", "--task-events", "--concurrency=2", "--loglevel=INFO", "-Q", "openrelik-worker-volatility"]
