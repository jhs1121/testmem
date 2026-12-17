FROM debian:stable-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends sleuthkit ewf-tools \
    && rm -rf /var/lib/apt/lists/*
