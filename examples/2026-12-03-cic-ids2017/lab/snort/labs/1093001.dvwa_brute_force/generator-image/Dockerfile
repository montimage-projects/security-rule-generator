FROM python:3.12-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends chromium chromium-driver \
 && rm -rf /var/lib/apt/lists/* && pip install --no-cache-dir selenium==4.54.0
ENV SE_OFFLINE=true
