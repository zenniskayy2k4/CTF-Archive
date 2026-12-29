FROM ubuntu:22.04

RUN apt-get update && apt-get install -y --no-install-recommends \
    socat \
    libstdc++6 \
    && rm -rf /var/lib/apt/lists/*

RUN useradd -m ctf

WORKDIR /home/ctf

COPY --chmod=0555 ./chall /home/ctf/chall
COPY --chmod=0444 ./flag.txt /home/ctf/flag.txt

RUN chown root:root /home/ctf/chall /home/ctf/flag.txt \
    && chmod 755 /home/ctf

USER ctf

EXPOSE 11111

CMD ["socat", "-T120", "TCP-LISTEN:11111,reuseaddr,fork", "EXEC:/home/ctf/chall,stderr"]