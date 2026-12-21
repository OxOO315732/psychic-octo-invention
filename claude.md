Claude route for apisix

```json
{
  "uri": "/claude/v1/*",
  "methods": ["GET", "POST", "OPTIONS"],
  "plugins": {
    "proxy-rewrite": {
      "regex_uri": [
        "^/claude/v1/(.*)",
        "/v1/$1"
      ],
      "headers": {
        "set": {
          "anthropic-version": "2023-06-01"
        }
      }
    },
    "cors": {
      "allow_origins": "https://YOUR-OPENWEBUI-DOMAIN",
      "allow_methods": "GET,POST,OPTIONS",
      "allow_headers": "Authorization,Content-Type,x-api-key,anthropic-version,anthropic-beta",
      "max_age": 3600
    }
  },
  "upstream": {
    "type": "roundrobin",
    "scheme": "https",
    "nodes": {
      "api.anthropic.com:443": 1
    }
  }
}
```
