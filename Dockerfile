# bfd4r-capture's image: BFD packets captured next to a router and
# dissected, one JSON line each (bfd/capture.rb, routescope
# docs/design/bfd-capture.md).
#
#   docker build -t bfd4r-capture .
#   docker run --rm --network container:ROUTER --cap-add NET_RAW bfd4r-capture -i eth0
#
# routescope runs it as IMAGE capture -i IFACE; the word "capture" is
# dropped. The router images take bfd4r as a build context instead
# (routescope docs/design/bfd-clients.md); this one holds only the
# library and tcpdump.
#
# This file is part of BFD4R, GPL 3 or later; see LICENSE.txt.

ARG RUBY_VERSION=4.0
FROM ruby:${RUBY_VERSION}-slim AS base

LABEL org.opencontainers.image.title="bfd4r-capture" \
      org.opencontainers.image.description="BFD packets captured and dissected, as JSON lines" \
      org.opencontainers.image.source="https://github.com/jeanmichel-gh/bfd4r" \
      org.opencontainers.image.licenses="GPL-3.0-or-later"

WORKDIR /bfd4r
COPY bfd/ bfd/
COPY exe/ exe/
COPY bfd4r.rb LICENSE.txt COPYING README.md ./
ENV PATH=/bfd4r/exe:$PATH \
    RUBYLIB=/bfd4r \
    RUBYOPT=--disable-did_you_mean

# ---- tests: docker build --target test .
FROM base AS test
COPY test/ test/
COPY docs/ docs/
RUN ruby test/run_unit.rb

# ---- the capture, the default target. tcpdump needs CAP_NET_RAW, given
# at run time (--cap-add NET_RAW); it runs as root for it.
FROM base AS capture
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends tcpdump && rm -rf /var/lib/apt/lists/*
ENTRYPOINT ["bfd4r-capture"]
