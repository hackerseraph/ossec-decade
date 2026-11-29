FROM php:8.5-apache

ARG OSSEC_GID=999
ARG TZ=America/Chicago

ENV OSSEC_DIR=/var/ossec/data \
    TZ=${TZ}

RUN groupadd -g "${OSSEC_GID}" ossec \
    && usermod -aG ossec www-data \
    && printf 'date.timezone = %s\n' "${TZ}" > /usr/local/etc/php/conf.d/timezone.ini \
    && sed -i \
       -e 's|/etc/ssl/certs/ssl-cert-snakeoil.pem|/var/lib/ossec-wui/tls/server.crt|' \
       -e 's|/etc/ssl/private/ssl-cert-snakeoil.key|/var/lib/ossec-wui/tls/server.key|' \
       /etc/apache2/sites-available/default-ssl.conf \
    && a2enmod ssl \
    && a2ensite default-ssl \
    && printf '%s\n' \
       '<DirectoryMatch "^/var/www/html/(lib|site|bin)(/|$)">' \
       'Require all denied' '</DirectoryMatch>' \
       '<FilesMatch "(^\.|\.sh$|^ossec_conf\.php$|^htaccess_def\.txt$)">' \
       'Require all denied' '</FilesMatch>' \
       > /etc/apache2/conf-available/ossec-wui.conf \
    && a2enconf ossec-wui

COPY index.php ossec_conf.php /var/www/html/
COPY bin/ /var/www/html/bin/
COPY lib/ /var/www/html/lib/
COPY site/ /var/www/html/site/
COPY css/ /var/www/html/css/
COPY js/ /var/www/html/js/
COPY img/ /var/www/html/img/
RUN install -d -o www-data -g www-data -m 0700 /var/cache/ossec-wui

COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod +x /usr/local/bin/docker-entrypoint.sh

EXPOSE 443
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["apache2-foreground"]
