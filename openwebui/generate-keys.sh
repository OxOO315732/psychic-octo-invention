#!/bin/bash
set -euo pipefail

read -rp "Enter an IP address or domain: " HOST

if [[ -z "$HOST" ]]; then
    echo "Error: IP address or domain cannot be empty."
    exit 1
fi

# Detect IPv4 address
if [[ "$HOST" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
    IFS='.' read -r a b c d <<< "$HOST"

    for octet in "$a" "$b" "$c" "$d"; do
        if (( 10#$octet > 255 )); then
            echo "Error: Invalid IPv4 address."
            exit 1
        fi
    done

    SAN="IP:$HOST"

# Detect hostname or domain
elif [[ "$HOST" =~ ^[a-zA-Z0-9]([a-zA-Z0-9.-]*[a-zA-Z0-9])?$ ]]; then
    SAN="DNS:$HOST"

else
    echo "Error: Invalid IP address or domain."
    exit 1
fi

mkdir -p certs

openssl req -x509 -nodes -days 365 \
    -newkey rsa:3072 \
    -keyout certs/privkey.pem \
    -out certs/fullchain.pem \
    -subj "/CN=$HOST" \
    -addext "subjectAltName=$SAN"

chmod 600 certs/privkey.pem
chmod 644 certs/fullchain.pem

echo ""
echo "Certificate generated successfully!"
echo "Host: $HOST"
echo "SAN: $SAN"
echo "Certificate: certs/fullchain.pem"
echo "Private key: certs/privkey.pem"
