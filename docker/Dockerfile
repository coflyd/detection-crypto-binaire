# Frozen environment for the whole project: corpus, detector and evaluation all run here.
# Target: ELF x86-64. On an Apple Silicon Mac, Docker emulates amd64 (slower, same results).
FROM --platform=linux/amd64 ubuntu:24.04@sha256:73b999393d07f2bf65a40373778a44dc9a6d54ad7718d29247d8ff9413c4d6a8

ENV DEBIAN_FRONTEND=noninteractive LANG=C.UTF-8

# Every Ubuntu package that influences a result is pinned to an exact version: the base image
# digest alone does not freeze what `apt-get install` downloads. If Ubuntu removes one of these
# versions from its mirrors, rebuild with the version listed in results/environment.txt taken
# from https://snapshot.ubuntu.com (see README, "Reproducibility").
RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc-13=13.3.0-6ubuntu2~24.04.1 \
        clang-17=1:17.0.6-9ubuntu1 \
        binutils=2.42-4ubuntu2.11 \
        libssl-dev=3.0.13-0ubuntu3.16 \
        libsodium-dev=1.0.18-1ubuntu0.24.04.1 \
        zlib1g-dev=1:1.3.dfsg-3.1ubuntu2.3 \
        libsqlite3-dev=3.45.1-1ubuntu2.11 \
        libpng-dev=1.6.43-5ubuntu0.7 \
        yara=4.5.0-1build2 python3-yara=4.5.0-1build1 \
        python3-pyelftools=0.30-1 python3-matplotlib=3.6.3-1ubuntu5 python3-pytest=7.4.4-1 \
        cmake=3.28.3-1build7 make ca-certificates curl bzip2 xz-utils file python3 \
    && rm -rf /var/lib/apt/lists/* \
    && ln -sf /usr/bin/gcc-13 /usr/local/bin/gcc \
    && ln -sf /usr/bin/clang-17 /usr/local/bin/clang

# mbedTLS 3.6.8 (Ubuntu only ships 2.28), built from the official release archive.
#   /opt/mbedtls                    headers + shared library (gcc -O2), for dynamic linking
#   /opt/mbedtls-static/<cc>-<opt>  one static library PER compiler and optimisation level
# Why one static library per variant: a distribution's static library is compiled once. Without
# these builds, the "compiler" and "optimisation" axes of the corpus would only change our small
# main(), never the library code where the constants live (report, section "Protocol").
ARG MBEDTLS_VERSION=3.6.8
ARG MBEDTLS_SHA256=bc54b818e87f49c0b3281dd85d24adaede0e63b4e822e3fbd49c005a38b9595b
RUN cd /tmp \
    && curl -sSLo mbedtls.tar.bz2 https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-${MBEDTLS_VERSION}/mbedtls-${MBEDTLS_VERSION}.tar.bz2 \
    && echo "${MBEDTLS_SHA256}  mbedtls.tar.bz2" | sha256sum -c - \
    && tar xjf mbedtls.tar.bz2 && cd mbedtls-${MBEDTLS_VERSION} \
    && cmake -S . -B build -DCMAKE_C_COMPILER=gcc-13 -DCMAKE_BUILD_TYPE=Release \
             -DENABLE_TESTING=OFF -DENABLE_PROGRAMS=OFF \
             -DUSE_SHARED_MBEDTLS_LIBRARY=ON -DUSE_STATIC_MBEDTLS_LIBRARY=OFF \
             -DCMAKE_INSTALL_PREFIX=/opt/mbedtls \
    && cmake --build build -j"$(nproc)" && cmake --install build \
    && for cc in gcc clang; do for opt in O0 O2 Os; do \
         bin=gcc-13; [ $cc = clang ] && bin=clang-17; \
         cmake -S . -B b-$cc-$opt -DCMAKE_C_COMPILER=$bin -DCMAKE_BUILD_TYPE=None \
               -DCMAKE_C_FLAGS="-$opt" -DENABLE_TESTING=OFF -DENABLE_PROGRAMS=OFF \
               -DUSE_SHARED_MBEDTLS_LIBRARY=OFF -DUSE_STATIC_MBEDTLS_LIBRARY=ON > /dev/null \
         && cmake --build b-$cc-$opt -j"$(nproc)" --target mbedcrypto > /dev/null \
         && mkdir -p /opt/mbedtls-static/$cc-$opt \
         && cp b-$cc-$opt/library/libmbedcrypto.a /opt/mbedtls-static/$cc-$opt/ || exit 1; \
       done; done \
    && cd / && rm -rf /tmp/mbedtls*

# Comparison tool: findcrypt-yara rules (reference [22] of the assignment), pinned commit.
ARG FINDCRYPT_COMMIT=044644b9c52ae3e7b2305bac15b0c12c9e31a282
ARG FINDCRYPT_SHA256=65c2315c3182d1ed8d7915c949a7c0d6e385399fe87dcb0b6bb4ef5aeb4ee886
RUN mkdir -p /opt/findcrypt \
    && curl -sSLo /opt/findcrypt/findcrypt3.rules https://raw.githubusercontent.com/polymorf/findcrypt-yara/${FINDCRYPT_COMMIT}/findcrypt3.rules \
    && echo "${FINDCRYPT_SHA256}  /opt/findcrypt/findcrypt3.rules" | sha256sum -c -

# BearSSL 0.6: realistic "trap" (bitsliced AES aes_ct: no S-box in memory). Same layout as
# mbedTLS: shared library for dynamic linking, one static library per compiler x optimisation.
# Source: Ubuntu's copy of the upstream 0.6 release ("+dfsg.1" only removes the prebuilt
# Windows tool T0Comp.exe, see debian/copyright; the library sources are unchanged).
ARG BEARSSL_TARBALL=bearssl_0.6+dfsg.1.orig.tar.xz
ARG BEARSSL_SHA256=102a625bd8f6155260867a50c508df8d8c3f796985dd744df1a68e5cd1a79004
RUN cd /tmp \
    && curl -sSLo bearssl.tar.xz http://archive.ubuntu.com/ubuntu/pool/universe/b/bearssl/${BEARSSL_TARBALL} \
    && echo "${BEARSSL_SHA256}  bearssl.tar.xz" | sha256sum -c - \
    && tar xJf bearssl.tar.xz && cd bearssl-0.6 \
    && make -j"$(nproc)" CC=gcc-13 LD=gcc-13 LDDLL=gcc-13 dll \
    && mkdir -p /opt/bearssl/lib /opt/bearssl/include \
    && cp build/libbearssl.so /opt/bearssl/lib/ && cp inc/*.h /opt/bearssl/include/ \
    && for cc in gcc clang; do for opt in O0 O2 Os; do \
         bin=gcc-13; [ $cc = clang ] && bin=clang-17; \
         make -j"$(nproc)" BUILD=b-$cc-$opt CC=$bin CFLAGS="-W -Wall -$opt -fPIC" lib > /dev/null \
         && mkdir -p /opt/bearssl-static/$cc-$opt \
         && cp b-$cc-$opt/libbearssl.a /opt/bearssl-static/$cc-$opt/ || exit 1; \
       done; done \
    && cd / && rm -rf /tmp/bearssl*

ENV MBEDTLS_PREFIX=/opt/mbedtls BEARSSL_PREFIX=/opt/bearssl \
    MBEDTLS_STATIC=/opt/mbedtls-static BEARSSL_STATIC=/opt/bearssl-static \
    FINDCRYPT_RULES=/opt/findcrypt/findcrypt3.rules
WORKDIR /work
