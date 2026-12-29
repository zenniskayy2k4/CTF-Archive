FROM ubuntu:22.04@sha256:104ae83764a5119017b8e8d6218fa0832b09df65aae7d5a6de29a85d813da2fb

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y \
    build-essential \
    bison \
    flex \
    gettext \
    autoconf \
    automake \
    autotools-dev \
    autoconf-archive \
    autopoint \
    libtool \
    libdevmapper-dev \
    libfuse-dev \
    xorriso \
    m4 \
    grub-pc-bin \
    grub-common \
    grub2-common \
    git \
    pkg-config \
    gawk \
    qemu-system-x86 \
    dosfstools mtools \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src

RUN git clone git://git.savannah.gnu.org/grub.git

WORKDIR /src/grub
RUN git checkout 86e8f2c4b021c854d14d32e1bce1576dcab7c14c
RUN git show 2c34af908ebf4856051ed29e46d88abd2b20387f | git apply -R

RUN sed -i 's|^//\(#define JPEG_DEBUG\)|\1|' grub-core/video/readers/jpeg.c

RUN ./bootstrap
RUN ./configure --target=i386 --prefix=$PWD/install --with-platform=pc --disable-werror

RUN find . -type f -exec sed -i 's/\bmawk\b/gawk/g' {} +

RUN make -j${nprocs}
RUN make install

RUN mkdir -p /src/iso/boot/grub && echo "jpegtest (hd1)/wallpaper.jpg" > /src/iso/boot/grub/grub.cfg
RUN /src/grub/grub-mkrescue --directory='/src/grub/install/lib/grub/i386-pc' -o /src/grub.iso --modules="biosdisk part_msdos fat jpeg normal" /src/iso


COPY flag.txt /flag
COPY challenge.py /src

ENTRYPOINT ["python3", "/src/challenge.py"]
