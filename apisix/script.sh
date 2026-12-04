
#!/bin/bash

set -euo pipefail

CONFIG="./apisix_conf/master/config.yaml"

# Check dependencies
for cmd in openssl python3; do
    command -v "$cmd" >/dev/null 2>&1 || {
        echo "ERROR: $cmd is not installed."
        exit 1
    }
done

# Check configuration file
if [[ ! -f "$CONFIG" ]]; then
    echo "ERROR: config.yaml not found: $CONFIG"
    exit 1
fi

# Generate a cryptographically secure 256-bit key
NEW_KEY=$(openssl rand -hex 32)

export CONFIG NEW_KEY

# Update YAML configuration
python3 <<'PY'
import os
import re
import sys

config = os.environ["CONFIG"]
new_key = os.environ["NEW_KEY"]

with open(config, "r") as f:
    content = f.read()

pattern = r'(?m)^(\s+key:\s*)["\']?[^"\'\s#]+["\']?(\s*(?:#.*)?)$'

matches = list(re.finditer(pattern, content))

if len(matches) != 1:
    sys.exit(
        f"ERROR: Expected exactly one key entry, found {len(matches)}."
    )

content = re.sub(
    pattern,
    lambda m: m.group(1) + '"' + new_key + '"' + m.group(2),
    content,
    count=1
)

with open(config, "w") as f:
    f.write(content)

print("SUCCESS: APISIX Admin API key updated.")
PY

echo
echo "APISIX ADMIN API KEY"
echo "$NEW_KEY"
echo