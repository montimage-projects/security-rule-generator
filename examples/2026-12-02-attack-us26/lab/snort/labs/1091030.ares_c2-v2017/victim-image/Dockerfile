FROM python:2.7-slim
RUN pip install --no-cache-dir Flask==0.12.2 Flask-Script==2.0.6 Flask-SQLAlchemy==2.3.2 SQLAlchemy==1.1.15 Werkzeug==0.12.2 Jinja2==2.10 MarkupSafe==1.0 itsdangerous==0.24 click==6.7 pygeoip==0.3.2
ADD https://github.com/sweetsoftware/Ares/archive/886afe27daac7ef5d1b269eb6dc93b639b6cd2cd.tar.gz /tmp/ares.tgz
RUN mkdir /ares && tar xzf /tmp/ares.tgz -C /ares --strip-components=1 && rm /tmp/ares.tgz \
 && cd /ares/server && python ares.py initdb
COPY benign_api.py /lab/benign_api.py
CMD ["sh", "-c", "if [ \"$MODE\" = benign ]; then exec python /lab/benign_api.py; else cd /ares/server && exec python ares.py runserver -h 0.0.0.0 -p 8080 --threaded; fi"]
