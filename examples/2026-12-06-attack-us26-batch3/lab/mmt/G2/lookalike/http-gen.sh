sleep 3
V=192.0.2.236
UA="Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:115.0) Gecko/20100101 Firefox/115.0"
C(){ curl -s -o /dev/null -w "%{http_code} $1\n" -A "$UA" "$@"; }
C http://$V/
C http://$V/static/jquery.min.js
C http://$V/files/report.2026.pdf
C http://$V/files/archive.tar.gz
C http://$V/files/setup-guide.pdf
C "http://$V/search?q=id&cmd=search&page=2"
C "http://$V/api?command=status"
C "http://$V/index.html?lang=en"
C -X POST -d "user=alice&comment=ls+is+a+command" http://$V/login/
C http://$V/style.css
