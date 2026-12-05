#!/bin/sh
adduser -D -H alice 2>/dev/null; mkdir -p /srv/shared/reports && echo "q3 numbers" > /srv/shared/reports/q3.txt && chmod -R 777 /srv/shared
printf 'Lab-Placeholder-1\nLab-Placeholder-1\n' | smbpasswd -a -s alice
exec smbd --foreground --no-process-group --debug-stdout
