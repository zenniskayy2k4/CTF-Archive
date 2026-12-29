ARG OPENWRT_VERSION=25.12.5

FROM debian:bookworm-slim@sha256:7b140f374b289a7c2befc338f42ebe6441b7ea838a042bbd5acbfca6ec875818 AS image-builder

ARG OPENWRT_VERSION
ARG IMAGEBUILDER=openwrt-imagebuilder-${OPENWRT_VERSION}-x86-64.Linux-x86_64.tar.zst
ARG MIRROR=https://downloads.openwrt.org/releases/${OPENWRT_VERSION}/targets/x86/64

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        curl \
        file \
        gawk \
        gzip \
        python3 \
        python3-distutils \
        unzip \
        wget \
        zstd \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build

RUN curl -fsSLO ${MIRROR}/${IMAGEBUILDER} \
    && curl -fsSLO ${MIRROR}/sha256sums \
    && grep "[* ]${IMAGEBUILDER}\$" sha256sums | sha256sum -c - \
    && tar --zstd -xf ${IMAGEBUILDER} --strip-components=1 \
    && rm ${IMAGEBUILDER}

COPY build/packages.txt /build/packages.txt
COPY build/files/ /build/rootfs/
COPY webui/ /build/rootfs/opt/webui/
COPY flagreader/ /build/rootfs/opt/flagreader/

RUN sed -i '/^CONFIG_GRUB_TIMEOUT=/d' .config \
    && echo 'CONFIG_GRUB_TIMEOUT="0"' >> .config

RUN make image \
        PROFILE="generic" \
        PACKAGES="$(grep -v '^#' /build/packages.txt | tr '\n' ' ')" \
        FILES="/build/rootfs" \
        ROOTFS_PARTSIZE=512

RUN gzip -dc bin/targets/x86/64/openwrt-*-x86-64-generic-ext4-combined.img.gz > /base.img


FROM debian:bookworm-slim@sha256:7b140f374b289a7c2befc338f42ebe6441b7ea838a042bbd5acbfca6ec875818

RUN apt-get update && apt-get install -y --no-install-recommends \
        openssh-client \
        qemu-system-x86 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=image-builder /base.img /base.img
COPY run/entrypoint.sh /entrypoint.sh

ENV TMPDIR=/tmp

ENTRYPOINT ["/entrypoint.sh"]
