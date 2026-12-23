set -e
rm -f /run/rsyslogd.pid
# Vigía necesita que los dos logs existan al arrancar
touch /var/log/demo/access.log
install -m 640 -g adm /dev/null /var/log/demo/auth.log
rsyslogd
/usr/sbin/sshd
exec nginx -g 'daemon off;'
