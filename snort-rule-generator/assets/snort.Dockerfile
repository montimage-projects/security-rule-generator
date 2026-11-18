# Pinned Snort 3 image for snort-rule-generator. Built by scripts/snort.sh image,
# which labels it with this file's sha256 and rebuilds when the file changes.
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache snort=3.7.3.0-r0 daq=3.0.19-r0 && snort -V
LABEL org.opencontainers.image.title="snort-rule-generator/snort" \
      org.opencontainers.image.version="3.7.3.0"
ENTRYPOINT ["snort"]
