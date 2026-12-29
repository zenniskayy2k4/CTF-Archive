FROM python:3.9-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN useradd -m -u 1000 appuser

RUN echo "flag{fake-flag}" > /flag && \
    chown root:root /flag && \
    chmod 600 /flag

RUN mkdir -p /opt/agent/spool && \
    chown root:root /opt/agent && chmod 755 /opt/agent && \
    chown appuser:appuser /opt/agent/spool && chmod 1777 /opt/agent/spool

RUN mkdir -p /tmp/evidence && \
    chown -R appuser:appuser /app /tmp/evidence

EXPOSE 5000

CMD ["python", "entrypoint.py"]
