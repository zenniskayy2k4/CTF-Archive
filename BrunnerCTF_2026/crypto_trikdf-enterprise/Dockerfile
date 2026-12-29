FROM python:3.14-slim@sha256:d6e0850f13fda0e2305d4c3c1c2f7930fe1042d34ddd958e49bba6ef685d0bb2

# Install socat
RUN apt-get update \
    && apt-get install -y --no-install-recommends socat \
    && rm -rf /var/lib/apt/lists/*

# Install dependencies
WORKDIR /app
COPY pyproject.toml .
RUN pip install --no-cache-dir .

# Copy challenge files
COPY secret.py trikdf.py ./

EXPOSE 1337

# Run with socat, spawn new instance per connection
CMD ["socat", "TCP-LISTEN:1337,fork,reuseaddr,bind=0.0.0.0", "EXEC:'python3 /app/trikdf.py'"]
