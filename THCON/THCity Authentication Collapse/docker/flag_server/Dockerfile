FROM php:8.2-apache

# Install build tools for compiling modules
RUN apt-get update && \
    apt-get install -y build-essential apache2-dev && \
    rm -rf /var/lib/apt/lists/*

RUN pecl install redis \
    && docker-php-ext-enable redis

# Set working directory for module source
WORKDIR /tmp

# Copy your module source code
COPY ./mod_auth_thcity.c .
COPY ./index.html ./image.php /var/www/html/
COPY ./images/ /var/www/html/images/
COPY ./secret/ /var/www/html/secret/
COPY ./thcon.conf /etc/apache2/conf-enabled/thcon.conf

ARG FLAG
ARG APACHE_DEBUG

# Compile the Apache module
# First flag is only in the compiled module ".so"
RUN sed -i "s/#FLAG#/${FLAG}/g" mod_auth_thcity.c
RUN apxs -i -a -c mod_auth_thcity.c

RUN rm -rf mod_auth_thcity.l* mod_auth_thcity.s* .libs/ && \
    sed -i '/flag/d' mod_auth_thcity.c # Remove flag from source

# Enable debug if set in thcon.conf
RUN if [ "${APACHE_DEBUG}" = "true" ];then \
        sed -i "s/# LogLevel/LogLevel/g" /etc/apache2/conf-enabled/thcon.conf; \
    fi

# Expose HTTP
EXPOSE 80

# Use default Apache foreground run
# CMD ["apache2-foreground", "-e", "debug"]
