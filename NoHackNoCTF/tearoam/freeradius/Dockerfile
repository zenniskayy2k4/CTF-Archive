# syntax=docker/dockerfile:1.7
ARG DEBIAN_IMAGE=debian:bookworm

FROM ${DEBIAN_IMAGE} AS build
ARG DEBIAN_FRONTEND=noninteractive
ARG FREERADIUS_REF=release_3_2_10
ARG FREERADIUS_COMMIT=9071ea041b9172e52eabbba91619afaf3a238795

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates \
      devscripts \
      equivs \
      gcc \
      git \
      patch \
      quilt \
 && rm -rf /var/lib/apt/lists/*

RUN git clone --depth 1 --branch "${FREERADIUS_REF}" \
      https://github.com/FreeRADIUS/freeradius-server.git /src/freeradius-server \
 && test "$(git -C /src/freeradius-server rev-parse HEAD)" = "${FREERADIUS_COMMIT}"

WORKDIR /src/freeradius-server

RUN touch -t 202001010000 debian/control \
 && debian/rules debian/control \
 && apt-get update \
 && echo y | mk-build-deps -irt "apt-get -yV" debian/control \
 && dpkg-buildpackage --jobs=auto -b -uc -us

FROM ${DEBIAN_IMAGE}
ARG DEBIAN_FRONTEND=noninteractive

COPY --from=build /src/*.deb /tmp/debs/

RUN groupadd -g 101 -r freerad \
 && useradd -u 101 -g freerad -r -M -d /etc/freeradius -s /usr/sbin/nologin freerad \
 && ln -fs /usr/share/zoneinfo/Etc/UTC /etc/localtime \
 && apt-get update \
 && apt-get install -y --no-install-recommends \
      /tmp/debs/libfreeradius3_*.deb \
      /tmp/debs/freeradius-common_*.deb \
      /tmp/debs/freeradius-config_*.deb \
      /tmp/debs/freeradius_[0-9]*.deb \
      /tmp/debs/freeradius-utils_*.deb \
 && apt-get clean \
 && rm -rf /var/lib/apt/lists/* /tmp/debs \
 && ln -s /etc/freeradius /etc/raddb \
 && install -d -o freerad -g freerad -m 0750 /run/freeradius /var/log/freeradius

COPY --chown=0:101 --chmod=0640 config/clients.conf /etc/freeradius/clients.conf
COPY --chown=0:101 --chmod=0640 config/proxy.conf /etc/freeradius/proxy.conf
COPY --chown=0:101 --chmod=0640 config/default /etc/freeradius/sites-available/default

USER freerad
EXPOSE 1812/udp 1813/udp
ENTRYPOINT ["freeradius", "-f"]
