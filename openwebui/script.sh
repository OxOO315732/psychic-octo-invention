#!/bin/bash

set -e

ENV_FILE=".env"

# Check OpenSSL
if ! command -v openssl >/dev/null 2>&1; then
    echo "Error: OpenSSL is not installed."
    exit 1
fi

# Don't overwrite an existing key
if grep -q "^WEBUI_SECRET_KEY=" "$ENV_FILE" 2>/dev/null; then
    echo "Secret key already exists. Keeping existing key."
    exit 0
fi

# Restrict file permissions
umask 077

# Generate a 256-bit secret
SECRET_KEY=$(openssl rand -hex 32)

# Save key
echo "WEBUI_SECRET_KEY=$SECRET_KEY" >> "$ENV_FILE"

chmod 600 "$ENV_FILE"

echo "Open WebUI secret key generated successfully."