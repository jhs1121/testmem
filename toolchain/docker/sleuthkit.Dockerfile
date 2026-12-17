FROM debian:stable-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends sleuthkit ewf-tools qemu-utils \
    && rm -rf /var/lib/apt/lists/*
