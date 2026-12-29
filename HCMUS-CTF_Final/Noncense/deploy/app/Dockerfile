FROM python:3.12-slim-bookworm

ENV USER dat2phit
ENV PORT 8001

RUN apt-get update -y && apt-get install -y python3-pip build-essential wget curl unzip

RUN pip install --upgrade pip
RUN adduser --disabled-password $USER

WORKDIR /app

COPY ./ /app

RUN pip install -r requirements.txt

EXPOSE $PORT

CMD ["python3", "app.py"]
