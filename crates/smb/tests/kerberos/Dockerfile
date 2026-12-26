# A Samba AD DC: a real KDC and an SMB file server in one container.
# Test fixture only: the realm and the credentials are throwaway.
FROM debian:trixie-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        samba samba-ad-dc samba-ad-provision samba-vfs-modules winbind smbclient && \
    rm -rf /var/lib/apt/lists/* /etc/samba/smb.conf && \
    mkdir -p /shares/MyShare && \
    chmod 777 /shares/MyShare

COPY entrypoint.sh /entrypoint.sh
ENTRYPOINT ["/bin/sh", "/entrypoint.sh"]
