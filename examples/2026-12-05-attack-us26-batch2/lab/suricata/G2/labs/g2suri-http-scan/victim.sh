set -e
mkdir -p /var/www/html/admin /var/www/html/images /var/www/html/docs
echo '<html><body><h1>Intranet</h1><a href="/docs/">docs</a></body></html>' > /var/www/html/index.html
echo admin > /var/www/html/admin/index.html; echo docs > /var/www/html/docs/index.html; echo ok > /var/www/html/robots.txt
cat > /etc/nginx/sites-enabled/default <<'EOF'
server { listen 80 default_server; root /var/www/html; index index.html; server_name _; location / { try_files $uri $uri/ =404; } }
EOF
exec nginx -g 'daemon off;'
