FROM python:2.7-slim
RUN pip install --no-cache-dir requests==2.18.4 Pillow==4.3.0
ADD https://github.com/sweetsoftware/Ares/archive/886afe27daac7ef5d1b269eb6dc93b639b6cd2cd.tar.gz /tmp/ares.tgz
RUN mkdir /ares && tar xzf /tmp/ares.tgz -C /ares --strip-components=1 && rm /tmp/ares.tgz \
 && cd /ares/agent && sed -e 's#__SERVER__#http://victim:8080#' -e 's/__HELLO_INTERVAL__/1/' -e 's/__IDLE_TIME__/60/' -e 's/__MAX_FAILED_CONNECTIONS__/20/' -e 's/__PERSIST__/False/' template_config.py > config.py
