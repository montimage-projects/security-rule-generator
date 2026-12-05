set -e
sleep 3
case "$1" in
 nmap-vuln) nmap -Pn -n -sV --script vuln --script-timeout 60s --host-timeout 600s -p 22,80 victim ;;
 dirb) dirb http://victim/ /usr/share/dirb/wordlists/small.txt -S -r ;;
 gobuster) gobuster dir -q -u http://victim/ -w /usr/share/dirb/wordlists/small.txt -t 10 --no-error || exit 1 ;;
 benign)
   for i in $(seq 3); do for p in / /docs/ /admin/ /robots.txt /favicon.ico /images/logo.png; do
     curl -s -o /dev/null -A 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36' http://victim$p; done; sleep 1; done
   curl -s -o /dev/null http://victim/ ; curl -s -o /dev/null -A 'Wget/1.21' http://victim/docs/ ;;
 *) echo "unknown mode $1"; exit 2;;
esac
