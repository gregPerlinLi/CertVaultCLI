# The static binaries of a release: dist/amd64/cvcli and dist/arm64/cvcli
FROM alpine:3.22
RUN apk add --no-cache ca-certificates
ARG TARGETARCH
COPY dist/${TARGETARCH}/cvcli /usr/local/bin/cvcli
ENV CVCLI_CONFIG_DIR=/config CVCLI_NO_KEYRING=1
RUN mkdir -m 700 /config
CMD ["cvcli", "--help"]
