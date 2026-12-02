# Ares agent (sweetsoftware/Ares agent/agent.py at 886afe27daac7ef5d1b269eb6dc93b639b6cd2cd) with its pinned requirements (requests 2.18.4,
# pyscreenshot 0.4.2), config pointed at the lab server; plus benign_client.py using the same requests library.
FROM python:2.7.18-slim
RUN pip install --no-cache-dir requests==2.18.4 urllib3==1.22 chardet==3.0.4 idna==2.6 certifi==2017.11.5 \
      pyscreenshot==0.4.2 EasyProcess==0.2.3 Pillow==4.3.0
ADD https://codeload.github.com/sweetsoftware/Ares/tar.gz/886afe27daac7ef5d1b269eb6dc93b639b6cd2cd /tmp/ares.tgz
RUN mkdir -p /opt && tar -xzf /tmp/ares.tgz -C /opt && mv /opt/Ares-886afe27daac7ef5d1b269eb6dc93b639b6cd2cd/agent /opt/agent && rm -rf /tmp/ares.tgz /opt/Ares-* \
 && sed -i -e 's#^SERVER = .*#SERVER = "http://victim:8080"#' -e 's#^PERSIST = .*#PERSIST = False#' /opt/agent/config.py
COPY gen.sh benign_client.py /opt/
