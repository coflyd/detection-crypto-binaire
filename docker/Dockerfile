# Environnement figé du projet : tout (corpus, détecteur, évaluation) tourne ici.
# Cible : ELF x86-64. Sur un Mac Apple Silicon, Docker émule amd64 (plus lent, mais identique).
FROM --platform=linux/amd64 ubuntu:24.04@sha256:73b999393d07f2bf65a40373778a44dc9a6d54ad7718d29247d8ff9413c4d6a8

ENV DEBIAN_FRONTEND=noninteractive LANG=C.UTF-8

# Versions imposées par le périmètre du projet (voir README, section « Versions ») :
#   gcc 13.x, clang 17.x, OpenSSL 3.0.x, libsodium 1.0.18 -> paquets Ubuntu 24.04
#   mbedTLS 3.x -> Ubuntu ne fournit que 2.28, on compile 3.6.8 depuis l'archive officielle
RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc-13 clang-17 make cmake ca-certificates curl bzip2 file binutils \
        libssl-dev libsodium-dev zlib1g-dev \
        yara python3 python3-pip python3-venv \
        python3-pyelftools python3-capstone python3-matplotlib python3-pytest python3-yara \
    && rm -rf /var/lib/apt/lists/* \
    && ln -sf /usr/bin/gcc-13 /usr/local/bin/gcc \
    && ln -sf /usr/bin/clang-17 /usr/local/bin/clang

ARG MBEDTLS_VERSION=3.6.8
ARG MBEDTLS_SHA256=bc54b818e87f49c0b3281dd85d24adaede0e63b4e822e3fbd49c005a38b9595b
RUN cd /tmp \
    && curl -sSLo mbedtls.tar.bz2 https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-${MBEDTLS_VERSION}/mbedtls-${MBEDTLS_VERSION}.tar.bz2 \
    && echo "${MBEDTLS_SHA256}  mbedtls.tar.bz2" | sha256sum -c - \
    && tar xjf mbedtls.tar.bz2 && cd mbedtls-${MBEDTLS_VERSION} \
    && cmake -S . -B build -DCMAKE_C_COMPILER=gcc-13 -DCMAKE_BUILD_TYPE=Release \
             -DENABLE_TESTING=OFF -DENABLE_PROGRAMS=OFF \
             -DUSE_SHARED_MBEDTLS_LIBRARY=ON -DUSE_STATIC_MBEDTLS_LIBRARY=ON \
             -DCMAKE_INSTALL_PREFIX=/opt/mbedtls \
    && cmake --build build -j"$(nproc)" && cmake --install build \
    && cd / && rm -rf /tmp/mbedtls*

# Règles YARA de comparaison : findcrypt-yara (réf. [22] de l'énoncé), commit figé.
ARG FINDCRYPT_COMMIT=044644b9c52ae3e7b2305bac15b0c12c9e31a282
ARG FINDCRYPT_SHA256=65c2315c3182d1ed8d7915c949a7c0d6e385399fe87dcb0b6bb4ef5aeb4ee886
RUN mkdir -p /opt/findcrypt \
    && curl -sSLo /opt/findcrypt/findcrypt3.rules https://raw.githubusercontent.com/polymorf/findcrypt-yara/${FINDCRYPT_COMMIT}/findcrypt3.rules \
    && echo "${FINDCRYPT_SHA256}  /opt/findcrypt/findcrypt3.rules" | sha256sum -c -

# BearSSL 0.6 : sert de cas « piège » réaliste (AES bitslicé aes_ct, sans S-box en mémoire).
ARG BEARSSL_SHA256=6705bba1714961b41a728dfc5debbe348d2966c117649392f8c8139efc83ff14
RUN cd /tmp \
    && curl -sSLo bearssl.tar.gz https://bearssl.org/bearssl-0.6.tar.gz \
    && echo "${BEARSSL_SHA256}  bearssl.tar.gz" | sha256sum -c - \
    && tar xzf bearssl.tar.gz && cd bearssl-0.6 \
    && make -j"$(nproc)" CC=gcc-13 LD=gcc-13 LDDLL=gcc-13 lib dll \
    && mkdir -p /opt/bearssl/lib /opt/bearssl/include \
    && cp build/libbearssl.a build/libbearssl.so /opt/bearssl/lib/ && cp inc/*.h /opt/bearssl/include/ \
    && cd / && rm -rf /tmp/bearssl*

ENV MBEDTLS_PREFIX=/opt/mbedtls BEARSSL_PREFIX=/opt/bearssl FINDCRYPT_RULES=/opt/findcrypt/findcrypt3.rules
WORKDIR /work
