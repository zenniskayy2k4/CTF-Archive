FROM php:8.2-apache@sha256:2a195673289c069f54a07c83353768df8930d1ee0a0e03faebe7b5aa51dabbcd

ARG APP_USER=app
ARG APP_UID=10001
ARG APP_GID=10001

# The entrypoint drops privileges itself, so it needs the ids at runtime too.
ENV APP_UID=${APP_UID}
ENV APP_GID=${APP_GID}

# Enable Apache rewrite module
RUN a2enmod rewrite

# Create non-root user
RUN groupadd --gid "${APP_GID}" "${APP_USER}" \
 && useradd --uid "${APP_UID}" --gid "${APP_GID}" --create-home --shell /usr/sbin/nologin "${APP_USER}"

WORKDIR /var/www/html

# Copy challenge files
COPY --chown=${APP_UID}:${APP_GID} index.php logs.php /var/www/html/
COPY --chown=${APP_UID}:${APP_GID} logs/ /var/www/html/logs/

# Create log directory and set permissions
RUN mkdir -p /var/www/html/logs \
 && touch /var/www/html/logs/access.log \
 && chown -R "${APP_UID}:${APP_GID}" /var/www/html \
 && find /var/www/html -type d -exec chmod 755 {} \; \
 && find /var/www/html -type f -exec chmod 644 {} \; \
 && chmod 775 /var/www/html/logs \
 && chmod 664 /var/www/html/logs/access.log

# Apache listens on 80 by default, which requires root.
# Change it to 8080 so we can run as a non-root user.
RUN sed -i 's/Listen 80/Listen 8080/' /etc/apache2/ports.conf \
 && sed -i 's/:80/:8080/g' /etc/apache2/sites-available/000-default.conf

# The flag is written to the filesystem root at startup, which needs root, so the
# container starts privileged and the entrypoint drops to ${APP_USER} before Apache runs.
COPY entrypoint.sh /entrypoint.sh
RUN chmod 755 /entrypoint.sh

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:8080/ || exit 1

ENTRYPOINT ["/entrypoint.sh"]
