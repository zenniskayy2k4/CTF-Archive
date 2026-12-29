FROM node:18-slim

RUN apt-get update && apt-get install -y openssl && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY package.json ./
RUN npm install

COPY . .

RUN chmod +x entrypoint.sh

EXPOSE 5003

ENTRYPOINT ["./entrypoint.sh"]
CMD ["node", "server.js"]
