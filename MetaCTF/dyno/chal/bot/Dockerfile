FROM python:3.13-slim@sha256:5a7bc62572092e849a3de833858cd2e5542fe24bc49e3fc54948c8b0d8ca4b29
RUN apt-get update
RUN apt-get upgrade -y
RUN apt-get install -y chromium chromium-driver

# Allows print statement output to be written to docker logs
ENV PYTHONUNBUFFERED=1

WORKDIR /app
COPY . /app/

RUN pip install --no-cache-dir -r requirements.txt

RUN useradd -m -u 10001 app && chown -R app:app /app
USER app

CMD ["python", "bot.py"]
