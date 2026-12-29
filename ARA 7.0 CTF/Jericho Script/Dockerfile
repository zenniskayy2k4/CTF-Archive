FROM python:slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y --no-install-recommends socat && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY --chmod=755 jerry run.py .

CMD ["socat", "tcp-listen:9001,reuseaddr,fork,nodelay", "exec:python3 ./run.py,stderr"]