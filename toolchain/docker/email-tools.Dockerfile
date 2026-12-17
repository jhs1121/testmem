FROM debian:stable-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends pst-utils ca-certificates \
    && rm -rf /var/lib/apt/lists/*
