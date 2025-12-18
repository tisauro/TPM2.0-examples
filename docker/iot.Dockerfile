FROM python:3.12-alpine AS builder

ENV TPM_TSS_VERSION="4.1.3"
ENV TPM_ABRMD_VERSION="3.0.0"
ENV TPM_PACKAGES="wget make build-base openssl-dev json-c-dev libuuid util-linux-dev linux-headers curl-dev glib-dev"

RUN apk add --no-cache \
    --no-check-certificate \
    $TPM_PACKAGES \
    elogind-dev \
    musl-dev \
    linux-headers \
    pkgconfig \
    build-base \
    alpine-sdk \
    swig \
    sudo \
    chrony

RUN pip install --upgrade pip wheel

WORKDIR /tmp

RUN \
  # download and build TPM 2.0 TSS stack \
  mkdir /tpm_tss-build && \
  cd /tpm_tss-build && \
  wget https://github.com/tpm2-software/tpm2-tss/releases/download/$TPM_TSS_VERSION/tpm2-tss-$TPM_TSS_VERSION.tar.gz && \
  tar xf tpm2-tss-$TPM_TSS_VERSION.tar.gz && \
  cd tpm2-tss-$TPM_TSS_VERSION && \
  ./configure --prefix=/usr --with-crypto=ossl --disable-doxygen-doc && \
  make -j$(nproc) all && make install && \
  cd / &&  rm -r tpm_tss-build

RUN \
  # download, compile and install the latest tpm2-abrmd version" \
  mkdir /tpm_abrmd-build && \
  cd /tpm_abrmd-build && \
  wget https://github.com/tpm2-software/tpm2-abrmd/releases/download/$TPM_ABRMD_VERSION/tpm2-abrmd-$TPM_ABRMD_VERSION.tar.gz && \
  tar xf tpm2-abrmd-$TPM_ABRMD_VERSION.tar.gz && \
  cd tpm2-abrmd-$TPM_ABRMD_VERSION && \
  ./configure  && \
  make -j$(nproc) all && make install && \
  cd / && rm -r /tpm_abrmd-build


# Below is a workaround to preserve symlinks
RUN mkdir -p /dlls && cp /usr/lib/libnettle* \
 /usr/lib/libtss2-rc.so* \
 /usr/lib/libtss2-fapi.so* \
 /usr/lib/libtss2-esys.so* \
 /usr/lib/libtss2-mu.so* \
 /usr/lib/libtss2-tctildr.so* \
 /usr/lib/libtss2-policy.so* \
 /usr/lib/libtss2-tcti-spi-helper.so* \
 /usr/lib/libtss2-sys.so* \
 /usr/lib/libjson-c.so* \
 /usr/lib/libtss2-tcti-device.so* \
 /usr/lib/libtss2-tcti-swtpm.so*  /dlls

WORKDIR /wheels
COPY ../requirements.txt .
RUN pip wheel -r requirements.txt --wheel-dir=/wheels
RUN pip install --no-index --find-links=/wheels/ $(find /wheels -name "*.whl")
RUN pip install cryptography pymodbus[serial]==3.6.8 requests==2.32.3 configobj==5.0.9 pymerkle


FROM python:3.12-alpine AS base

# sdbus on alpine example reference: https://github.com/python-sdbus/python-sdbus/blob/master/test/containers/Containerfile-alpine
RUN apk update && \
    apk upgrade && \
    apk add --no-cache \
    dbus \
    openssl \
    elogind-dev \
    libcurl


RUN pip install --upgrade pip

COPY --from=builder /wheels /wheels
COPY --from=builder /dlls /usr/lib/

RUN pip install --no-index --find-links=/wheels/ $(find /wheels -name "*.whl") && \
    rm -rf /wheels


CMD ["/bin/sh"]

# use this target to run tests inside the docker container
FROM base AS tests
COPY ./requirements-dev.txt .
COPY ./requirements.txt .
RUN pip install --no-cache-dir --upgrade -r /requirements-dev.txt
RUN pip install --no-cache-dir --upgrade -r /requirements.txt

COPY /tests ./tests
#RUN pytest /tests --junitxml=./repos/tests.xml