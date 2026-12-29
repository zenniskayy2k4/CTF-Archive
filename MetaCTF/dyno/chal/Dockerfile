FROM php:8.1-apache@sha256:72f0c0134922985022d55a39b0390d35dc7a10e961aa6c44fa35b4c3102f4268

RUN apt-get update && apt-get install -y \
    sqlite3 \
    libsqlite3-dev \
    curl \
    libcurl4-openssl-dev


RUN docker-php-ext-install pdo_sqlite
RUN docker-php-ext-install curl

WORKDIR /var/www/html
COPY --chown=www-data:www-data . .

EXPOSE 80