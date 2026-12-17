FROM alpine:3.20
RUN apk add --no-cache john python3 perl
ENTRYPOINT ["/bin/sh"]
