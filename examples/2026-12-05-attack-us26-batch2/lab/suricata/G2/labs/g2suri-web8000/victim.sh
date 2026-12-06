set -e
mkdir -p /srv/a && cd /srv/a && for i in 1 2 3 4 5 6; do echo "asset $i" > a$i.js; done; echo '<html>app</html>' > index.html
python3 -m http.server 9000 --bind 0.0.0.0 >/dev/null 2>&1 &
exec python3 -m http.server 8000 --bind 0.0.0.0
