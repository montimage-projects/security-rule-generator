#!/bin/bash
# Build-time setup: throwaway lab accounts (exist only in this container), inert files, configs.
set -euo pipefail
useradd -m -s /bin/bash labuser  && echo 'labuser:labpass'  | chpasswd   # throwaway lab account
useradd -m -s /bin/bash labadmin && echo 'labadmin:labpass' | chpasswd  # throwaway lab account
useradd -m -s /bin/bash ftpuser  && echo 'ftpuser:ftppass'  | chpasswd   # throwaway lab account
echo 'labadmin ALL=(root) NOPASSWD: /usr/sbin/iptables, /usr/sbin/iptables-save' > /etc/sudoers.d/labadmin
chmod 0440 /etc/sudoers.d/labadmin
rm -f /etc/ssh/ssh_host_*          # host keys are generated at container start, never baked in
mkdir -p /run/sshd /var/run/vsftpd/empty /srv/tftp /srv/www /srv/msfftp /run/named /var/lib/bind
# Inert files. tool.exe: an MZ header and a text string, no code (not executable).
python3 /lab/mkfiles.py
cp /lab/vsftpd.conf /etc/vsftpd.conf
chown -R tftp:tftp /srv/tftp; chmod 0777 /srv/tftp
chmod 0666 /srv/tftp/c2960x-universalk9-mz.152-7.E6.bin   # tftpd-hpa overwrites only world-writable files
chown -R bind:bind /run/named /var/lib/bind
cp /lab/zones/*.db /var/lib/bind/ && chown bind:bind /var/lib/bind/*.db
