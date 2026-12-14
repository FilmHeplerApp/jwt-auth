FROM php:8.4-cli-alpine

WORKDIR /var/www/app

RUN apk add --no-cache \
    bash \
    git \
    unzip

RUN apk add --no-cache --virtual .build-deps $PHPIZE_DEPS linux-headers \
    && pecl install xdebug \
    && docker-php-ext-enable xdebug \
    && apk del .build-deps

COPY --from=composer:2 /usr/bin/composer /usr/bin/composer

RUN touch /var/log/xdebug.log \
    && chmod 777 /var/log/xdebug.log

CMD ["php", "-a"]
