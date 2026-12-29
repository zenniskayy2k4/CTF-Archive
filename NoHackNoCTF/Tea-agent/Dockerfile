FROM alpine:3.20

RUN apk add --no-cache ca-certificates \
    && adduser -D -u 1000 ctf

WORKDIR /app

COPY agent /app/agent
COPY mcp_memory /app/mcp_memory
COPY flag.txt /flag

RUN chmod 0555 /app/agent /app/mcp_memory \
    && chmod 0444 /flag

USER ctf

EXPOSE 1337

CMD ["/app/agent"]
