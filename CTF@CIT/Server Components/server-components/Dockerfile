FROM node:20-alpine AS deps
WORKDIR /app

COPY package.json ./
RUN npm config set registry https://registry.npmjs.org/ \
    && npm install

FROM node:20-alpine AS builder
WORKDIR /app

COPY --from=deps /app/node_modules ./node_modules
COPY . .

ENV NEXT_TELEMETRY_DISABLED=1
RUN npm run build

FROM node:20-alpine AS runner
WORKDIR /app

ENV NODE_ENV=production
ENV NEXT_TELEMETRY_DISABLED=1
ENV PORT=5555
ENV HOSTNAME=0.0.0.0

# Create unprivileged user/group
RUN addgroup -S ctf && adduser -S -G ctf -h /home/ctf ctf

# Create flag in final image, outside the web root
RUN mkdir -p /opt \
    && echo 'CIT{test_flag}' > /opt/flag.txt \
    && chmod 0444 /opt/flag.txt \
    && chown root:root /opt/flag.txt

# Copy built app
COPY --from=builder /app /app

# Make app readable by the unprivileged user
RUN chown -R ctf:ctf /app

USER ctf

EXPOSE 5555

CMD ["node_modules/.bin/next", "start", "-H", "0.0.0.0", "-p", "5555"]
