# syntax=docker/dockerfile:1
# Builds a GPL/LGPL-free Linux tesseract closure for the ForenSight OCR sidecar.
# Driver: tools/build-tesseract-linux-docker.py. Rationale: THIRD-PARTY-NOTICES.md §2.1.
FROM ubuntu:24.04

# Pinned upstream sources. SHA-256s recorded in THIRD-PARTY-NOTICES.md §5.1.
ARG TIFF_VER=4.7.2
ARG TIFF_SHA256=672bd7d10aee4606171afb864f3570b83340f6a33e2c186dc0512f7145ffdf6a
ARG LEPT_VER=1.87.0
ARG LEPT_SHA256=c73363397f96eb1295602bf44d708a994ad42046c791bf03ea0505d829bdb6a7
ARG TESS_VER=5.5.3
ARG TESS_SHA256=9218e62793116d42a9f6d14cd9348518b27f382096eea3d0f2d1a24616bb5884

ENV DEBIAN_FRONTEND=noninteractive
# Toolchain plus the leaf codecs taken from Ubuntu unchanged; libtiff-dev is deliberately NOT here.
RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential cmake pkg-config ca-certificates curl patchelf python3 xz-utils \
      zlib1g-dev libjpeg-dev libpng-dev libwebp-dev libzstd-dev liblzma-dev \
      libdeflate-dev liblerc-dev libgif-dev libopenjp2-7-dev \
    && rm -rf /var/lib/apt/lists/*

ENV PREFIX=/opt/fs
ENV PKG_CONFIG_PATH=$PREFIX/lib/pkgconfig
ENV CPPFLAGS=-I$PREFIX/include
ENV LDFLAGS=-L$PREFIX/lib
ENV LD_LIBRARY_PATH=$PREFIX/lib
WORKDIR /src

# libtiff without JBIG-KIT (GPL); every other codec is requested explicitly so a missing one fails the build.
RUN curl -sLO https://download.osgeo.org/libtiff/tiff-${TIFF_VER}.tar.gz \
 && echo "${TIFF_SHA256}  tiff-${TIFF_VER}.tar.gz" | sha256sum -c - \
 && tar xzf tiff-${TIFF_VER}.tar.gz && cd tiff-${TIFF_VER} \
 && ./configure --prefix=$PREFIX --disable-static --disable-jbig \
      --enable-zlib --enable-libdeflate --enable-jpeg --enable-lerc \
      --enable-lzma --enable-zstd --enable-webp \
      --disable-tools --disable-tests --disable-contrib --disable-docs \
 && make -j"$(nproc)" && make install

# Leptonica against the rebuilt libtiff (no system tiff headers exist in this image).
RUN curl -sLO https://github.com/DanBloomberg/leptonica/releases/download/${LEPT_VER}/leptonica-${LEPT_VER}.tar.gz \
 && echo "${LEPT_SHA256}  leptonica-${LEPT_VER}.tar.gz" | sha256sum -c - \
 && tar xzf leptonica-${LEPT_VER}.tar.gz && cd leptonica-${LEPT_VER} \
 && ./configure --prefix=$PREFIX --disable-static --disable-programs \
 && make -j"$(nproc)" && make install

# Tesseract with libcurl and libarchive off — ForenSight only ever hands it a local image path.
RUN curl -sL -o tesseract-${TESS_VER}.tar.gz https://github.com/tesseract-ocr/tesseract/archive/refs/tags/${TESS_VER}.tar.gz \
 && echo "${TESS_SHA256}  tesseract-${TESS_VER}.tar.gz" | sha256sum -c - \
 && tar xzf tesseract-${TESS_VER}.tar.gz && cd tesseract-${TESS_VER} \
 && cmake -B build -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=$PREFIX \
      -DDISABLE_CURL=ON -DDISABLE_ARCHIVE=ON \
      -DBUILD_TRAINING_TOOLS=OFF -DBUILD_TESTS=OFF -DBUILD_SHARED_LIBS=ON \
 && cmake --build build -j"$(nproc)" && cmake --install build

# Gate 1: the three build switches actually took, read back from the ELF, not from the build log.
RUN set -eu; ls -l $PREFIX/lib; \
    tiff=$(readelf -d "$(readlink -f $PREFIX/lib/libtiff.so)" | grep NEEDED); \
    tess=$(readelf -d "$(readlink -f $PREFIX/lib/libtesseract.so)" | grep NEEDED); \
    printf '%s\n' "--- libtiff DT_NEEDED ---" "$tiff" "--- libtesseract DT_NEEDED ---" "$tess"; \
    if printf '%s' "$tiff" | grep -q libjbig; then echo "FAIL: libtiff still links libjbig"; exit 1; fi; \
    for c in libwebp libzstd liblzma libLerc libdeflate libjpeg libz.so; do \
      if ! printf '%s' "$tiff" | grep -q "$c"; then echo "FAIL: libtiff lost codec $c"; exit 1; fi; done; \
    for b in libcurl libarchive; do \
      if printf '%s' "$tess" | grep -q "$b"; then echo "FAIL: libtesseract still links $b"; exit 1; fi; done; \
    echo "gate 1 ok: DT_NEEDED clean"

# Reuse the shipped bundler — same SYSTEM_SONAMES, same $ORIGIN RPATH, same empty-env verification.
COPY bundle-tesseract-linux.py /tools/
RUN python3 /tools/bundle-tesseract-linux.py --out /out --tesseract $PREFIX/bin/tesseract

# Gate 2: no GPL/LGPL library survived into the closure that actually ships.
RUN set -eu; ls /out/linux-*/lib; \
    bad=$(ls /out/linux-*/lib | grep -E 'libjbig|libcurl|libgnutls|libnettle|libhogweed|libgmp|libidn2|libunistring|libssh|librtmp|libkeyutils|libtasn1|libacl|libiconv|liblzo2' || true); \
    if [ -n "$bad" ]; then echo "FAIL: copyleft present: $bad"; exit 1; fi; \
    echo "gate 2 ok: no copyleft in closure"

# ImageMagick lands AFTER bundling: its jbig-linked libtiff must not reach the bundler, but tests $ORIGIN below.
RUN apt-get update && apt-get install -y --no-install-recommends imagemagick fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/*

# Gate 3: real OCR of PNG/JPEG/TIFF via OcrSidecarRunner's exact argument array; the transcription is asserted, not the exit code.
RUN --mount=from=tessdata,target=/tessdata \
    mkdir -p /ocrtest && cd /ocrtest \
 && convert -size 1100x140 xc:white -font /usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf \
      -pointsize 64 -fill black -annotate +20+95 'FORENSIGHT OCR GATE' t.png \
 && convert t.png -quality 95 t.jpg && convert t.png -compress lzw t.tif \
 && cp -r /tessdata /ocrtest/tessdata \
 && for f in t.png t.jpg t.tif; do \
      out=$(env -i /out/linux-*/tesseract /ocrtest/$f stdout -l eng+hin --tessdata-dir /ocrtest/tessdata -c tessedit_create_tsv=1 2>/dev/null | cut -f12 | tr '\n' ' '); \
      echo "$f -> $out"; \
      echo "$out" | grep -q 'FORENSIGHT' || { echo "FAIL: OCR of $f did not transcribe"; exit 1; }; \
    done \
 && echo "gate 3 ok: PNG/JPEG/TIFF all transcribe"
