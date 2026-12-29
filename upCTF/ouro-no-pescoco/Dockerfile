# Stage 1: Build Quarkus JAR
FROM maven:3.9-eclipse-temurin-17 AS quarkus-build
WORKDIR /app
COPY quarkus-backend/pom.xml .
COPY quarkus-backend/src ./src
RUN mvn package -DskipTests -B

# Stage 2: Single runtime container
FROM node:18-slim

RUN apt-get update && apt-get install -y \
    chromium \
    fonts-liberation \
    libappindicator3-1 \
    libasound2 \
    libatk-bridge2.0-0 \
    libatk1.0-0 \
    libcups2 \
    libdbus-1-3 \
    libdrm2 \
    libgbm1 \
    libgtk-3-0 \
    libnspr4 \
    libnss3 \
    libx11-xcb1 \
    libxcomposite1 \
    libxdamage1 \
    libxrandr2 \
    xdg-utils \
    python3 \
    python3-pip \
    python3-venv \
    supervisor \
    openjdk-17-jre-headless \
    --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*

# Set up Quarkus
COPY --from=quarkus-build /app/target/quarkus-app /app/quarkus
COPY quarkus-backend/flag.txt /flag.txt

# Set up Flask
WORKDIR /app/flask-frontend
COPY flask-frontend/requirements.txt .
RUN python3 -m venv venv && venv/bin/pip install --no-cache-dir -r requirements.txt
COPY flask-frontend/ .

# Set up Puppeteer bot
WORKDIR /app/puppeteer-bot
COPY puppeteer-bot/package.json .
RUN npm install --production
COPY puppeteer-bot/ .

# Supervisord config
COPY supervisord.conf /etc/supervisord.conf

EXPOSE 5000
CMD ["supervisord", "-c", "/etc/supervisord.conf"]
