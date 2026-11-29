# Draft for OSS-Fuzz; see README.md in this directory.
FROM gcr.io/oss-fuzz-base/base-builder-rust
RUN git clone --depth 1 https://github.com/webrtc-rs/rtc $SRC/rtc
WORKDIR $SRC/rtc
COPY build.sh $SRC/
