#!/bin/bash
# One office server: web (nginx :80), web app (:8000), SSH (:22), DNS (dnsmasq :53), FTP (pyftpdlib :21).
R=/var/www/html; mkdir -p $R/css $R/img; for p in index about news contact; do echo "<html><body>$p</body></html>" > $R/$p.html; done
echo 'body{}' > $R/css/site.css; head -c 4096 /dev/urandom > $R/img/hero.jpg
nginx
ssh-keygen -A >/dev/null; useradd -m -s /bin/bash officeuser 2>/dev/null; echo 'officeuser:staffpass' | chpasswd; mkdir -p /run/sshd; /usr/sbin/sshd -p 22 -o PasswordAuthentication=yes
dnsmasq -k --user=root -p 53 --no-resolv --no-hosts --log-facility=- --address=/#/192.0.2.20 --txt-record=example.com,"v=spf1 -all" --mx-host=example.com,mail.example.com,10 --cname=www.example.org,example.org --srv-host=_ldap._tcp.corp.example,dc1.corp.example,389 &
mkdir -p /srv/ftp /srv/app && echo ok > /srv/app/index.html
(cd /srv/app && python3 -m http.server 8000 >/dev/null 2>&1 &)
exec python3 -m pyftpdlib -p 21 -w -d /srv/ftp -u officeuser -P staffpass
