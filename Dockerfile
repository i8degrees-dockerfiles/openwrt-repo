# Dockerfile:jeff

FROM debian:13-slim

ENV \
  DIR_INDEX_DEBUG=1

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        curl \
        gunicorn \
        lsof \
        nginx \
        openssl \
        python3-gunicorn \
    && mkdir -p /var/cache/nginx/dir_index && \
    chown -R www-data:www-data /var/cache/nginx && \
    rm -rf /var/lib/apt/lists/* /etc/nginx/sites-enabled/default

# Import OpenWrt release signing keys into a standalone gpgv keyring
# (You can alternatively COPY local openwrt-keys.asc /tmp/ and run gpg --dearmor)
#RUN gpg --no-default-keyring --keyring /opt/openwrt-keyring.gpg \
#  --keyserver hkps://https://ubuntu.com \
#  --recv-keys 0x54CC74307A2C6DC9 0xCD84BCED626471F1 0x88CA59E88F681580 && \
#rm -rf /root/.gnupg

WORKDIR /opt
COPY openwrt-repo.conf /etc/nginx/conf.d/openwrt-repo.conf
COPY dir-index.py /opt/dir-index.py

EXPOSE 80

CMD ["sh", "-c", "gunicorn --workers 2 --bind unix:/run/dir-index.sock --umask 0007 --group www-data dir-index:application & exec nginx -g 'daemon off;'"]
#CMD ["sh", "-c", "gunicorn --workers 2 --bind unix:/run/dir-index.sock --umask 0007 --group www-data --reload --reload-engine=poll dir-index:application & exec nginx -g 'daemon off;'"]

