FROM alpine:3.22
RUN apk add --no-cache openssh-server && adduser -D -s /sbin/nologin labuser && passwd -u labuser >/dev/null 2>&1 || true
COPY entrypoint.sh /entrypoint.sh
ENTRYPOINT ["/bin/sh", "/entrypoint.sh"]
