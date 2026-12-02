# Ares C2 server (sweetsoftware/Ares at 886afe27daac7ef5d1b269eb6dc93b639b6cd2cd, 2017-12-07, the last commit) with its pinned Python 2 requirements,
# plus a plain Flask REST app (benign.py) on the same stack for the benign trace.
FROM python:2.7.18-slim
RUN pip install --no-cache-dir Flask==0.12.2 Flask-Script==2.0.6 Flask-SQLAlchemy==2.3.2 SQLAlchemy==1.1.15 \
      Werkzeug==0.12.2 Jinja2==2.10 MarkupSafe==1.0 itsdangerous==0.24 click==6.7 pygeoip==0.3.2
ADD https://codeload.github.com/sweetsoftware/Ares/tar.gz/886afe27daac7ef5d1b269eb6dc93b639b6cd2cd /tmp/ares.tgz
RUN mkdir -p /srv && tar -xzf /tmp/ares.tgz -C /srv && mv /srv/Ares-886afe27daac7ef5d1b269eb6dc93b639b6cd2cd /srv/ares && rm /tmp/ares.tgz
COPY start.sh seed.py run_server.py benign.py /srv/
