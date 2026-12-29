FROM python:3.9.17-buster

RUN echo "deb http://archive.debian.org/debian/ buster main contrib non-free" > /etc/apt/sources.list
RUN echo "deb http://archive.debian.org/debian-security/ buster/updates main contrib non-free" >> /etc/apt/sources.list

RUN apt-get update \
    && apt-get install -y nginx uwsgi gcc iptables \
    --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .

RUN python3 -m venv venv
RUN . /app/venv/bin/activate && pip install -r requirements.txt

COPY app .
COPY nginx.conf /etc/nginx/nginx.conf

COPY flag /flag
RUN mv /flag /flag-`cat /proc/sys/kernel/random/uuid`.txt

EXPOSE 80

CMD ["/bin/bash", "-c", "iptables -A INPUT -i lo -j ACCEPT && iptables -A OUTPUT -d 127.0.0.11 -j DROP && iptables -A OUTPUT -o lo -j ACCEPT && iptables -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT && iptables -P OUTPUT DROP && service nginx start && /app/venv/bin/uwsgi --ini /app/uwsgi-internal.ini & /app/venv/bin/uwsgi --ini /app/uwsgi.ini"]
