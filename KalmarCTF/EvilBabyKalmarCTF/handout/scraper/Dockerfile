FROM alpine:latest

# Setup
RUN apk add --no-cache python3 py3-pip wget git
ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1

# FlaggyMcFlagface
COPY flag.txt /flag.txt

# Create the /app directory where we will download challenge files
WORKDIR /app

# https://github.com/JohnHammond/ctfd-download
RUN wget https://raw.githubusercontent.com/JohnHammond/ctfd-download/d0585767ddfa61920b982398f140f84e1ae2486f/download.py
RUN wget https://raw.githubusercontent.com/JohnHammond/ctfd-download/d0585767ddfa61920b982398f140f84e1ae2486f/requirements.txt

RUN pip3 install --break-system-packages -r requirements.txt
# RUN pip3 install --break-system-packages rich

RUN adduser -S scraper --shell /bin/sh

WORKDIR /tmp
# Run download.py as the scraper user
CMD ["sh", "-c", "cp /app/download.py /tmp/; chmod 444 /tmp/download.py; su scraper -c 'while true; do sleep 30; python3 /tmp/download.py -u http://ctfd:8000/challenges -o functf -n functf -c session=donthaveone; done'"]
# Most beautiful CMD you've ever seen