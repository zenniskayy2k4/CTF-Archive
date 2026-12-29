FROM python:3.14-slim

RUN apt-get update && apt-get install -y socat netcat-traditional && rm -rf /var/lib/apt/lists/*

COPY main.py /app/main.py
COPY jabberwocky.txt /app/jabberwocky.txt

EXPOSE 5090

WORKDIR /app

CMD ["socat", "TCP-LISTEN:1234,reuseaddr,fork", "EXEC:python3 /app/main.py"]