FROM python:2.7-slim
RUN pip install --no-cache-dir requests==2.18.4 Pillow==4.3.0
ADD https://github.com/sweetsoftware/Ares/archive/65503b38406ed2b85b030a5421b2aa2feb64afc1.tar.gz /tmp/ares.tgz
RUN mkdir /ares && tar xzf /tmp/ares.tgz -C /ares --strip-components=1 && rm /tmp/ares.tgz
