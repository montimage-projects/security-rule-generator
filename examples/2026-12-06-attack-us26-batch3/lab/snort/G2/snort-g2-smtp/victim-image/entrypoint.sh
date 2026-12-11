#!/bin/bash
# Configure Postfix for the isolated lab domain lab.test and run it in the foreground.
set -e
postconf -e "myhostname=mail.lab.test"
postconf -e "mydomain=lab.test"
postconf -e "myorigin=lab.test"
postconf -e "mydestination=lab.test, mail.lab.test, localhost.localdomain, localhost"
postconf -e "mynetworks=203.0.113.224/28, 127.0.0.0/8"
postconf -e "inet_interfaces=all"
postconf -e "inet_protocols=ipv4"
postconf -e "smtpd_reject_unlisted_recipient=yes"
postconf -e "smtpd_banner=mail.lab.test ESMTP Postfix"
postconf -e "compatibility_level=3.6"
postconf -e "maillog_file=/dev/stdout"
newaliases 2>/dev/null || true
postfix check 2>/dev/null || true
exec /usr/sbin/postfix start-fg
