#!/bin/bash
# OpenSSH server listening on 22 (standard) and 2200 (non-standard, T1571). Throwaway lab account.
ssh-keygen -A >/dev/null
useradd -m -s /bin/bash labuser 2>/dev/null; echo 'labuser:labpass' | chpasswd
mkdir -p /run/sshd
exec /usr/sbin/sshd -D -e -p 22 -p 2200 -o PasswordAuthentication=yes
