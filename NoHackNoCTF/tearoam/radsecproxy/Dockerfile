# syntax=docker/dockerfile:1.7
ARG DEBIAN_IMAGE=debian:bookworm

FROM ${DEBIAN_IMAGE} AS build
ARG DEBIAN_FRONTEND=noninteractive
ARG RADSECPROXY_REF=1.11.2
ARG RADSECPROXY_COMMIT=1e3cd62517b419e501f16b632b334ed8129d1bf1

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      autoconf \
      automake \
      build-essential \
      ca-certificates \
      git \
      libssl-dev \
      libtool \
      nettle-dev \
      pkg-config \
 && rm -rf /var/lib/apt/lists/*

RUN git clone --depth 1 --branch "${RADSECPROXY_REF}" \
      https://github.com/radsecproxy/radsecproxy.git /src/radsecproxy \
 && test "$(git -C /src/radsecproxy rev-parse HEAD)" = "${RADSECPROXY_COMMIT}"

WORKDIR /src/radsecproxy
RUN autoreconf -fi \
 && ./configure --prefix=/usr --sysconfdir=/etc/radsecproxy \
 && make -j"$(nproc)" \
 && make DESTDIR=/out install

FROM ${DEBIAN_IMAGE}
ARG DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates \
      libnettle8 \
      libssl3 \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --system --gid 10101 radsecproxy \
 && useradd --system --uid 10101 --gid 10101 \
      --home-dir /nonexistent --shell /usr/sbin/nologin radsecproxy \
 && install -d -o radsecproxy -g radsecproxy -m 0750 \
      /etc/radsecproxy /etc/radsecproxy/pki /run/radsecproxy

COPY --from=build /out/ /
COPY --chown=0:10101 --chmod=0640 radsecproxy.conf /etc/radsecproxy/radsecproxy.conf
COPY --chown=0:10101 --chmod=0640 certs/ca.crt /etc/radsecproxy/pki/ca.crt
COPY --chown=0:10101 --chmod=0640 certs/radsec-client.crt /etc/radsecproxy/pki/radsec-client.crt
COPY --chown=0:10101 --chmod=0640 certs/radsec-client.key /etc/radsecproxy/pki/radsec-client.key

USER radsecproxy
EXPOSE 1812/udp 1813/udp
ENTRYPOINT ["radsecproxy", "-f", "-c", "/etc/radsecproxy/radsecproxy.conf"]

