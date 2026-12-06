#!/bin/bash
# Attacker-controlled FTP drop server: pyftpdlib 2.2 with a write-enabled throwaway account.
mkdir -p /srv/ftp && cd /srv/ftp
exec python3 -m pyftpdlib -p 21 -w -d /srv/ftp -u labuser -P labpass
