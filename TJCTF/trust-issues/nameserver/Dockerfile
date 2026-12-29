FROM python:3.12-slim-bookworm

RUN python3 -m pip install urllib3 flask gunicorn cryptography --no-cache-dir
WORKDIR /app 
COPY ./ ./

CMD ["gunicorn", "-w2", "-t4", "--access-logfile", "/app/logs.txt", "--graceful-timeout", "0", "-b0.0.0.0:5000", "app:app"]