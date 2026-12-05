# OpenSSH server (Debian 12 package) listening on 22 and 2200. labuser:labpass is a throwaway lab account.
FROM debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openssh-server \
    && rm -rf /var/lib/apt/lists/* && mkdir -p /run/sshd \
    && useradd -m -s /bin/bash labuser && echo 'labuser:labpass' | chpasswd \
    && printf 'Port 22\nPort 2200\nPasswordAuthentication yes\nUsePAM yes\n' > /etc/ssh/sshd_config.d/lab.conf
CMD ["/usr/sbin/sshd", "-D", "-e"]
