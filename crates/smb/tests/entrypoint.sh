#!/bin/sh
# Sets the servers up on the container's first start (provisioning needs the
# running container's capabilities, so it can't be part of the image), then
# runs the KDC in the background and the file server in the foreground.
set -eu

DC_CONF=/dc/etc/smb.conf

if [ ! -e "$DC_CONF" ]; then
    # The KDC: a domain controller without its file server (s3fs), DNS and
    # everything else that isn't needed for tickets.
    samba-tool domain provision \
        --configfile=/dev/null \
        --targetdir=/dc \
        --server-role=dc \
        --realm="$REALM" \
        --domain="$DOMAIN" \
        --host-name=dc \
        --adminpass=Throwaway-Admin-1 \
        --dns-backend=NONE \
        --option="server services = ldap cldap kdc"

    samba-tool domain passwordsettings set --configfile="$DC_CONF" --complexity=off --min-pwd-length=1
    samba-tool user create --configfile="$DC_CONF" "$TEST_USER" "$TEST_PASSWORD"

    # The file server's account. The clients reach the server as SERVICE_NAME;
    # the second name is for the health check, since smbclient doesn't use
    # Kerberos for "localhost". A standalone server refuses tickets with a PAC,
    # so the flag (NO_AUTH_DATA_REQUIRED, with NORMAL_ACCOUNT) leaves it out.
    samba-tool user create --configfile="$DC_CONF" smbd --random-password
    samba-tool spn add --configfile="$DC_CONF" "cifs/$SERVICE_NAME" smbd
    samba-tool spn add --configfile="$DC_CONF" cifs/files.smb.test smbd
    ldbmodify --url=/dc/private/sam.ldb <<EOF
dn: CN=smbd,CN=Users,DC=smb,DC=test
changetype: modify
replace: userAccountControl
userAccountControl: $((0x2000200))
EOF
    samba-tool domain exportkeytab --configfile="$DC_CONF" /etc/samba/smbd.keytab --principal=smbd

    # The file server. The same user, for NTLM and for the files' owner.
    printf '\n[global]\n%s\n' "$EXTRA_GLOBAL_CONFIG" >>/etc/samba/smb.conf
    useradd --no-create-home --badname "$TEST_USER"
    printf '%s\n%s\n' "$TEST_PASSWORD" "$TEST_PASSWORD" | smbpasswd -s -a "$TEST_USER"

    # The DFS links, for dfs.rs. The clients reach the server as SERVICE_NAME,
    # so the targets use that name too. NoSuchShare doesn't exist.
    ln -s "msdfs:$SERVICE_NAME\\MyShare" /shares/DfsShare/link
    ln -s "msdfs:$SERVICE_NAME\\NoSuchShare,$SERVICE_NAME\\MyShare" /shares/DfsShare/failover
    ln -s "msdfs:$SERVICE_NAME\\NoSuchShare" /shares/DfsShare/broken

    # For the health check, which runs in this container.
    cat >/etc/krb5.conf <<EOF
[libdefaults]
    default_realm = $REALM
[realms]
    $REALM = {
        kdc = 127.0.0.1
    }
EOF
fi

samba --configfile="$DC_CONF" --foreground --no-process-group --debug-stdout &
exec smbd --foreground --no-process-group --debug-stdout
