# FTP server: ProFTPD on pinned Debian 12 (as cyberlab's ftp-bruteforce template). caldera:exfilpass is a throwaway lab account.
FROM debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends proftpd-core \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -s /bin/bash caldera && echo 'caldera:exfilpass' | chpasswd \
    && echo "quarterly figures" > /home/caldera/readme.txt
COPY proftpd.conf /etc/proftpd/proftpd.conf
EXPOSE 21
CMD ["proftpd", "--nodaemon", "-c", "/etc/proftpd/proftpd.conf"]
