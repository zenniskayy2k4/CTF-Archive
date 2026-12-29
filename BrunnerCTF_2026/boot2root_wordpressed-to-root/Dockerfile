FROM wordpress:7.0.0-php8.2-apache@sha256:0b6e5bf0ed2518696a34ba3812370743b0ad3e2676882967ff5c712e51425c03 AS wordpress-source

FROM debian:trixie-20240408-slim@sha256:70955dce615f114142818e95339f6ae9b461cf424d79d59ca2b04ec725d4dbc8

ARG CHALLENGE_FLAG=brunner{REDACTED}
ARG DEBIAN_SNAPSHOT=20240408T000000Z

RUN printf '%s\n' \
        "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT} trixie main" \
        > /etc/apt/sources.list \
    && rm -f /etc/apt/sources.list.d/debian.sources \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        apache2 \
        ca-certificates \
        curl \
        gcc \
        libc6-dev \
        libapache2-mod-php8.2 \
        php8.2 \
        php8.2-curl \
        php8.2-gd \
        php8.2-mbstring \
        php8.2-mysql \
        php8.2-xml \
        php8.2-zip \
        sudo \
    && a2enmod rewrite \
    && printf '%s\n' \
        '<Directory /var/www/>' \
        '    AllowOverride FileInfo' \
        '</Directory>' \
        > /etc/apache2/conf-available/brunnerne-wordpress.conf \
    && a2enconf brunnerne-wordpress \
    && rm -rf /var/lib/apt/lists/*

COPY --from=wordpress-source /usr/src/wordpress /usr/src/wordpress
COPY theme/brunnerne-docs /usr/src/wordpress/wp-content/themes/brunnerne-docs
COPY docker/seed.php /usr/local/src/brunnerne-seed.php
COPY docker/install.php /usr/local/src/brunnerne-install.php
COPY docker/entrypoint.sh /usr/local/bin/brunnerne-entrypoint.sh

RUN install -d -m 0700 /root \
    && printf '%s\n' "$CHALLENGE_FLAG" > /root/flag \
    && chmod 0600 /root/flag \
    && chmod 0755 /usr/local/bin/brunnerne-entrypoint.sh \
    && chmod 0644 /usr/local/src/brunnerne-seed.php /usr/local/src/brunnerne-install.php

EXPOSE 80

ENTRYPOINT ["/usr/local/bin/brunnerne-entrypoint.sh"]
