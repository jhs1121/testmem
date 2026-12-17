FROM ubuntu:24.04

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl libfmt9 libsnappy1v5 liblzma5 libyara10 libfuse3-3 \
    && rm -rf /var/lib/apt/lists/*

RUN curl -L --fail --silent --show-error \
      -o /tmp/memnixfs.tar.gz \
      https://github.com/MemNixFS/MemNixFS/releases/download/v1.2/MemNixFS-1.2-Linux.tar.gz \
    && echo '7fbdf390f213dbadb4ef0042999d676387e1e44c4b8678ee9f51af299a15b20f  /tmp/memnixfs.tar.gz' | sha256sum -c - \
    && mkdir -p /opt/memnixfs \
    && tar -xzf /tmp/memnixfs.tar.gz -C /opt/memnixfs --strip-components=1 \
    && rm /tmp/memnixfs.tar.gz

ENTRYPOINT ["/opt/memnixfs/memnixfs"]
