# Generator image: Selenium driving a real headless Chromium (stands in for the CIC-IDS2017 in-house Selenium framework).
# Built with network access; the running lab has none.
FROM python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b
RUN apt-get update && apt-get install -y --no-install-recommends chromium chromium-driver \
 && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir selenium==4.27.1
