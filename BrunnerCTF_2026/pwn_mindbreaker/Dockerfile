# syntax=docker/dockerfile:1

FROM debian:bookworm AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl git file binwalk util-linux \
        gcc-arm-linux-gnueabi libc6-dev-armel-cross golang-go \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build

ARG FW_URL=https://www.lego.com/cdn/cs/set/assets/bltce45522bf8342efa/EV3_Firmware_V1.09H.bin
RUN curl -fSL "$FW_URL" -o EV3_Firmware.bin

COPY emulator/ /build/emulator/
RUN bash /build/emulator/setup-rootfs.sh /build/EV3_Firmware.bin /opt/ev3/rootfs

RUN arm-linux-gnueabi-gcc -shared -fPIC -O2 -nostdlib \
        -march=armv5te -marm -mfloat-abi=soft \
        -fno-stack-protector -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 \
        -o /opt/ev3/rootfs/fbshim.so /build/emulator/fbshim.c \
    && if arm-linux-gnueabi-readelf -V /opt/ev3/rootfs/fbshim.so 2>/dev/null | grep -qi 'GLIBC'; then \
         echo "shim references versioned glibc symbols" >&2; exit 1; fi

ENV GOPATH=/go
ENV GO111MODULE=off
RUN git clone --depth 1 https://github.com/ev3dev/lmsasm /go/src/github.com/ev3dev/lmsasm \
    && go get gopkg.in/yaml.v2 \
    && cd /go/src/github.com/ev3dev/lmsasm/lmsasm \
    && go build -o /usr/local/bin/lmsasm .

COPY emulator/programs/ /opt/ev3/emulator/programs/
RUN /usr/local/bin/lmsasm -output /opt/ev3/emulator/programs/hello.rbf \
        /opt/ev3/emulator/programs/hello.lms

FROM python:3.12-slim AS final

RUN apt-get update && apt-get install -y --no-install-recommends \
        qemu-user-static busybox-static bsdutils \
    && rm -rf /var/lib/apt/lists/*

COPY server/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt

COPY --from=builder /opt/ev3/rootfs            /opt/ev3/rootfs
COPY --from=builder /usr/local/bin/lmsasm      /usr/local/bin/lmsasm
COPY --from=builder /opt/ev3/emulator/programs /opt/ev3/emulator/programs
COPY emulator/run.sh emulator/ev3lcd.py /opt/ev3/emulator/
COPY server/ /opt/ev3/server/
COPY flag.txt /flag.txt

RUN cp /usr/bin/qemu-arm-static /opt/ev3/rootfs/usr/bin/qemu-arm-static \
    && cp "$(command -v busybox)" /opt/ev3/rootfs/bin/busybox_x86 \
    && chmod +x /opt/ev3/emulator/run.sh /opt/ev3/server/entrypoint.sh \
    && chmod 600 /flag.txt

WORKDIR /opt/ev3
EXPOSE 80
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:80/')" || exit 1
ENTRYPOINT ["/opt/ev3/server/entrypoint.sh"]
