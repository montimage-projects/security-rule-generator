#!/bin/bash
# One branch per trace (MODE = trace name without .pcap); an unknown mode fails.
set -u
host="$1"; mode="$2"
sleep 4
VIP=$(getent hosts "$host" | awk '{print $1}')
echo "victim=$VIP mode=$mode"
case "$mode" in
  mix)   # a working day in one minute: browsing, DNS, SSH admin, FTP file exchange, pings
    sleep 2
    UA='Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:109.0) Gecko/20100101 Firefox/115.0'
    for round in 1 2; do
      curl -s -o /dev/null -A "$UA" -H 'Accept-Language: en-US' "http://$VIP/" "http://$VIP/css/site.css" "http://$VIP/js/app.js" "http://$VIP/images/logo.png" "http://$VIP/favicon.ico"
      for p in about.html contact.html products/ products/item1.html products/item2.html robots.txt missing-page.html; do curl -s -o /dev/null -A "$UA" "http://$VIP/$p"; sleep 0.3; done
      sleep 1
    done
    for i in 1 2 3; do curl -s -o /dev/null "http://$VIP:8000/"; sleep 1; done
    Q() { dig +time=2 +tries=1 @"$VIP" "$@" >/dev/null || true; sleep 0.2; }
    for n in www.google.com www.microsoft.com update.microsoft.com login.live.com www.amazon.com d2v9k5x3abc8.cloudfront.net e8218.dscb1.akamaiedge.net fp-afd-nocache.azureedge.net ocsp.digicert.com time.windows.com; do Q A $n; Q AAAA $n; done
    Q MX example.com; Q TXT example.com; Q TXT selector1._domainkey.example.com; Q CNAME www.example.org; Q SRV _ldap._tcp.corp.example; Q PTR 10.2.0.192.in-addr.arpa
    Q TXT 44d88612fea8a8f36de82e1278abb02f.malware.hash.cymru.com     # one MD5 hash lookup (hex label)
    Q A 0123456789abcdef0123456789abcdef.analytics.example.net        # one hex tracking subdomain
    Q TXT 275a021bbfb6489e54d471899f7db9d1.663fc695ec2fe2a2c4538aabf651fd0f.sha256.example-av.net
    Q +noedns A www.wikipedia.org; Q +noedns A intranet.corp.example
    cat > /tmp/pw.sh <<'EOF'
#!/bin/sh
echo staffpass
EOF
    chmod +x /tmp/pw.sh; export SSH_ASKPASS=/tmp/pw.sh SSH_ASKPASS_REQUIRE=force DISPLAY=:0
    setsid -w ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PubkeyAuthentication=no officeuser@"$VIP" 'uptime; df -h' </dev/null || exit 1
    echo "minutes of meeting" > /tmp/minutes.txt
    curl -sS -T /tmp/minutes.txt ftp://$VIP/minutes-2026-12-05.txt --user officeuser:staffpass || exit 1
    curl -sS -o /dev/null ftp://$VIP/minutes-2026-12-05.txt --user officeuser:staffpass || exit 1
    ping -c 4 -i 0.5 "$VIP" || exit 1 ;;
  *) echo "Error: mode '$mode' has no branch in gen.sh" >&2; exit 2;;
esac
