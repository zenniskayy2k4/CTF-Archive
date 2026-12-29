FROM python:3.14-slim as app

RUN apt-get update && apt-get install -y micropython && rm -rf /var/lib/apt/lists/*

FROM pwn.red/jail
COPY --from=app / /srv
COPY main.py /srv/app/run
RUN chmod 755 /srv/app/run
ENV JAIL_MEM=20M JAIL_TIME=60 JAIL_CONNS_PER_IP=20 JAIL_TMP_SIZE=5M