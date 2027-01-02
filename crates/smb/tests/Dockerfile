# The server for the integration tests: a Samba file server that accepts NTLM,
# Kerberos and guests, and its KDC (a Samba AD DC), in one container.
# Test fixture only: the realm and the credentials are throwaway.
FROM debian:trixie-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        samba samba-ad-dc samba-ad-provision samba-vfs-modules smbclient ldb-tools && \
    rm -rf /var/lib/apt/lists/* /etc/samba/smb.conf && \
    mkdir -p /shares/MyShare /shares/PublicShare /shares/DfsShare && \
    chmod -R 777 /shares

# The realm and the domain are also in smb.conf.
ENV REALM=SMB.TEST \
    DOMAIN=SMBTEST \
    SERVICE_NAME=localhost \
    TEST_USER=LocalAdmin \
    TEST_PASSWORD=123456 \
    EXTRA_GLOBAL_CONFIG=

COPY smb.conf /etc/samba/smb.conf
COPY entrypoint.sh /entrypoint.sh
ENTRYPOINT ["/bin/sh", "/entrypoint.sh"]

# Healthy once a Kerberos logon to the share works.
HEALTHCHECK --interval=2s --timeout=10s --retries=60 \
    CMD smbclient //files.smb.test/MyShare -I 127.0.0.1 -U "$TEST_USER@$REALM%$TEST_PASSWORD" --use-kerberos=required -c ls
