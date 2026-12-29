FROM ubuntu:22.04@sha256:0e0a0fc6d18feda9db1590da249ac93e8d5abfea8f4c3c0c849ce512b5ef8982

ARG APP_USER=app
ARG APP_UID=10001
ARG APP_GID=10001

RUN apt-get update && \
  apt-get install -y socat && \
  rm -rf /var/lib/apt/lists/*

RUN groupadd --gid "${APP_GID}" "${APP_USER}" \
  && useradd --uid "${APP_UID}" --gid "${APP_GID}" --create-home --shell /usr/sbin/nologin "${APP_USER}" \
  && mkdir -p /app \
  && chown -R "${APP_UID}:${APP_GID}" /app

WORKDIR /app

COPY --chown=${APP_UID}:${APP_GID} . /app

RUN chown -R root:root /app \
  && chmod -R 755 /app \
  && install -o "${APP_UID}" -g "${APP_GID}" -m 0644 /dev/null /app/flag.txt

EXPOSE 8080

USER ${APP_UID}:${APP_GID}

ENTRYPOINT ["/app/entrypoint.sh"]
