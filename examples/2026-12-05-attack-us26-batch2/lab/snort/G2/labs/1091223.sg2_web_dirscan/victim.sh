#!/bin/bash
# nginx (Kali nginx-light 1.30.6) serving a small static site on TCP 80.
R=/var/www/html
mkdir -p $R/products $R/images $R/css $R/admin $R/js
for p in index about contact products/index products/item1 products/item2 admin/index; do
  printf '<html><head><title>%s</title><link rel="stylesheet" href="/css/site.css"></head><body><h1>%s</h1><a href="/about.html">about</a></body></html>\n' "$p" "$p" > $R/$p.html
done
cp $R/index.html $R/products/index.html; echo 'body{font-family:sans-serif}' > $R/css/site.css; echo 'console.log(1)' > $R/js/app.js
head -c 2048 /dev/urandom > $R/images/logo.png; printf 'User-agent: *\nDisallow: /admin/\n' > $R/robots.txt
exec nginx -g 'daemon off;'
