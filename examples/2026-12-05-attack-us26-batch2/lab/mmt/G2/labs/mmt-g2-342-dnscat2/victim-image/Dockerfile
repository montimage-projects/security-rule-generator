# dnscat2 server (Ruby) at a pinned commit, on ruby:3.3 (has the compilers the native gems need); gems resolved fresh from the Gemfile.
FROM ruby:3.3@sha256:21e6a5125535e13999143c49b6471f68c92a74d8faad0a3541c51b11de0266ad
ADD --checksum=sha256:6cd434471312a00999014fb5f1f52465b1414669baef2436896189798617f91d https://github.com/iagox86/dnscat2/archive/42f8d783488836c0e24ff25571684170be0a0cc2.tar.gz /src/dnscat2.tar.gz
LABEL org.opencontainers.image.revision="42f8d783488836c0e24ff25571684170be0a0cc2" org.opencontainers.image.source="https://github.com/iagox86/dnscat2"
RUN mkdir -p /opt/dnscat2 && tar -xzf /src/dnscat2.tar.gz -C /opt/dnscat2 --strip-components=1 \
    && cd /opt/dnscat2/server && rm -f Gemfile.lock && bundle install && bundle list
