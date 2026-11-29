FROM php:8.3-apache

ARG OSSEC_GID=999
ARG TZ=America/Chicago

ENV OSSEC_DIR=/var/ossec/data \
    TZ=${TZ}

RUN groupadd -g ${OSSEC_GID} ossec \
    && usermod -aG ossec www-data \
    && echo "date.timezone = ${TZ}" > /usr/local/etc/php/conf.d/timezone.ini \
    && openssl req -x509 -nodes -days 3650 -newkey rsa:2048 \
       -keyout /etc/ssl/private/ssl-cert-snakeoil.key \
       -out /etc/ssl/certs/ssl-cert-snakeoil.pem \
       -subj "/CN=ossec-wui" \
       -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
    && a2enmod ssl \
    && a2ensite default-ssl

COPY . /var/www/html
RUN chown -R www-data:www-data /var/www/html \
    && install -d -o www-data -g www-data -m 0700 /var/cache/ossec-wui

COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod +x /usr/local/bin/docker-entrypoint.sh

EXPOSE 443
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["apache2-foreground"]
