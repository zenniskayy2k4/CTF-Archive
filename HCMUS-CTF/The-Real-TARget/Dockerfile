FROM python:3.14.5

COPY flag /flag
RUN mv /flag /flag-`cat /proc/sys/kernel/random/uuid`.txt

RUN pip install --no-cache-dir gunicorn flask

RUN useradd dat2phit

COPY src/app.py /app/app.py
RUN chmod 1775 /app
RUN chmod 644 /app/app.py
RUN chown -R root:dat2phit /app

WORKDIR /app
USER dat2phit

ENV PYTHONDONTWRITEBYTECODE=1

EXPOSE 5000
CMD ["gunicorn", "--workers", "4", "--bind", "0.0.0.0:5000", "--access-logfile", "-", "--error-logfile", "-", "app:app"]