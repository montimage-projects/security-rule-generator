FROM python:2.7-slim
RUN pip install --no-cache-dir CherryPy==8.9.1
ADD https://github.com/sweetsoftware/Ares/archive/65503b38406ed2b85b030a5421b2aa2feb64afc1.tar.gz /tmp/ares.tgz
RUN mkdir /ares && tar xzf /tmp/ares.tgz -C /ares --strip-components=1 && rm /tmp/ares.tgz \
 && cd /ares/server && python db_init.py \
 && sed -i "s/server.socket_host: '127.0.0.1'/server.socket_host: '0.0.0.0'/" conf/server.conf
COPY benign_api.py /lab/benign_api.py
CMD ["sh", "-c", "if [ \"$MODE\" = benign ]; then exec python /lab/benign_api.py; else cd /ares/server && exec python server.py; fi"]
