# Dockerfile:jeff

FROM debian:13-slim

ENV \
  DIR_INDEX_DEBUG=1

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        adduser \
        curl \
        findutils \
        gunicorn \
        htop \
        jq \
        lsof \
        moreutils \
        openssl \
        procps \
        python3-gunicorn \
        socat \
        yq \
    && rm -rf /var/lib/apt/lists/* \
    && addgroup --gid 101 nginx \
    && adduser --verbose --disabled-password --shell /usr/sbin/nologin --home /var/www --gid 33 --uid 101 nginx

# Import OpenWrt release signing keys into a standalone gpgv keyring
# (You can alternatively COPY local openwrt-keys.asc /tmp/ and run gpg --dearmor)
#RUN gpg --no-default-keyring --keyring /opt/openwrt-keyring.gpg \
#  --keyserver hkps://https://ubuntu.com \
#  --recv-keys 0x54CC74307A2C6DC9 0xCD84BCED626471F1 0x88CA59E88F681580 && \
#rm -rf /root/.gnupg

USER nginx
WORKDIR /opt

CMD ["sh", "-c", "gunicorn --workers 2 --bind unix:/run/dir-index/dir-index.sock --umask 0007 --group www-data dir-index:application"]
#CMD ["sh", "-c", "gunicorn --workers 2 --bind unix:/run/dir-index.sock --umask 0007 --group www-data --reload --reload-engine=poll dir-index:application & exec nginx -g 'daemon off;'"]

