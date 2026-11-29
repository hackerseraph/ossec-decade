FROM php:7.4-apache

ARG OSSEC_GID=999
ARG TZ=America/Chicago

ENV OSSEC_DIR=/var/ossec/data \
    TZ=${TZ}

RUN apt-get update && apt-get install -y --no-install-recommends openssl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g ${OSSEC_GID} ossec \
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
RUN chown -R www-data:www-data /var/www/html

EXPOSE 443
