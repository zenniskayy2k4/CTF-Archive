FROM python:3.12-slim-bookworm

RUN python3 -m pip install urllib3 flask gunicorn cryptography requests --no-cache-dir
WORKDIR /app 
COPY ./ ./

CMD ["gunicorn", "-b0.0.0.0:5000", "app:app"]