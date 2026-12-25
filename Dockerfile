ARG baseImg=arm64v8/alpine:3.20

FROM ${baseImg}

RUN apk add --no-cache \
    bash \
    build-base \
    git \
    wget \
    autoconf \
    automake \
    libtool \
    pkgconf \
    coreutils \
    bzip2 \
    linux-headers \
    openssl-dev \
    openssl-libs-static \
    zlib-dev \
    zlib-static \
    perl \
    m4

WORKDIR /app

ENV TARGET=aarch64-alpine-linux-musl \
    CC="gcc -static" \
    CFLAGS="-Os -ffunction-sections -fdata-sections -fno-exceptions -fno-rtti" \
    LDFLAGS="-static -Wl,--gc-sections -Wl,--strip-all"

# Only sftp-server is taken from OpenSSH. Pinned to a release: the head of its master branch does
# not always compile, and a release of this repository should not change with it.
ARG OPENSSH_TAG=V_10_6_P2
ARG OPENSSH_COMMIT=d449e662b6b8b8cb20e852d8084c269af1c5e8f1
RUN git -c advice.detachedHead=false clone --depth=1 --branch "$OPENSSH_TAG" \
        https://github.com/openssh/openssh-portable && \
    test "$(git -C openssh-portable rev-parse HEAD)" = "$OPENSSH_COMMIT"
WORKDIR /app/openssh-portable

RUN autoreconf && \
    ./configure \
    --host=${TARGET} \
    --disable-server \
    --disable-strip \
    --disable-pkcs11 \
    --disable-security-key \
    --without-openssl \
    --without-zlib-version-check \
    --without-openssl-header-check \
    --with-sandbox=no \
    --with-pam=no \
    --with-selinux=no \
    --with-kerberos5=no \
    --with-libedit=no \
    --with-ldns=no \
    CC="${CC}" \
    CFLAGS="${CFLAGS}" \
    LDFLAGS="${LDFLAGS}" \
    LIBS="-static -lz -lcrypto -lssl"
    
RUN make -j"$(nproc)"

WORKDIR /app

ADD . /app

ENV DROPBEAR_VERSION=2024.86

# ENV LDFLAGS=-static-libgcc
# ENV CFLAGS="-ffunction-sections -fdata-sections"
# ENV LTM_CFLAGS=-Os

RUN ./configure --host=${TARGET} --enable-static CC="${CC}" CFLAGS="${CFLAGS}" LDFLAGS="${LDFLAGS}"
RUN make -j"$(nproc)" PROGRAMS="dropbear dbclient dropbearkey dropbearconvert scp" MULTI=1
