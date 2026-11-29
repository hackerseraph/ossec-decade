FROM php:7.4-apache

ARG OSSEC_GID=999
ARG TZ=America/Chicago

ENV OSSEC_DIR=/var/ossec/data \
    TZ=${TZ}

RUN groupadd -g ${OSSEC_GID} ossec \
    && usermod -aG ossec www-data \
    && echo "date.timezone = ${TZ}" > /usr/local/etc/php/conf.d/timezone.ini

COPY . /var/www/html
RUN chown -R www-data:www-data /var/www/html

EXPOSE 80
