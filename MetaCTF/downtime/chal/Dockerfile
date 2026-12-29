FROM php:8.2.34-apache-bookworm@sha256:b7a1e3d89a445c94f47d5292f7a5268fa4fc848ff378c780b91aca013491dd87

COPY mpm_prefork.conf /etc/apache2/mods-available/mpm_prefork.conf
COPY keepalive.conf /etc/apache2/conf-enabled/zz-keepalive.conf

COPY public/ /var/www/html/

COPY flag.txt /flag.txt
RUN chmod 0444 /flag.txt

RUN chown -R www-data:www-data /var/www/html

EXPOSE 80

CMD ["sh", "-c", ". /etc/apache2/envvars; rm -f /var/run/apache2/apache2.pid; exec apache2 -DFOREGROUND -C 'PidFile /tmp/ap.pid' -C 'ServerName localhost'"]
