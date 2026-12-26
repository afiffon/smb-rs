#!/bin/sh
# Provisions the domain on the container's first start (it needs the running
# container's capabilities, so it can't be part of the image), then runs Samba.
set -eu

if [ ! -e /etc/samba/smb.conf ]; then
    # auth_audit logs every logon to the share with its mechanism.
    samba-tool domain provision \
        --server-role=dc \
        --realm="$REALM" \
        --domain="$DOMAIN" \
        --host-name=dc \
        --adminpass="$ADMIN_PASSWORD" \
        --dns-backend=NONE \
        --option="server services = -dns -dnsupdate" \
        --option="log level = 1 auth_audit:4"

    # The clients reach the server under this name, so the KDC must know a
    # service principal for it.
    samba-tool spn add "cifs/$SERVICE_NAME" 'DC$'
    samba-tool user create "$TEST_USER" "$TEST_PASSWORD"

    # For the health check, which runs in this container.
    cat >/etc/krb5.conf <<EOF
[libdefaults]
    default_realm = $REALM
[realms]
    $REALM = {
        kdc = 127.0.0.1
    }
EOF

    cat >>/etc/samba/smb.conf <<EOF

[MyShare]
    path = /shares/MyShare
    read only = no
    create mask = 0777
    directory mask = 0777
EOF
fi

exec samba --foreground --no-process-group --debug-stdout
