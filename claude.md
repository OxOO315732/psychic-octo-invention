Claude route for apisix

```json
{
  "uri": "/claude/*",
  "methods": ["GET", "POST", "OPTIONS"],
  "plugins": {
    "proxy-rewrite": {
      "regex_uri": [
        "^/claude/(.*)",
        "/v1/$1"
      ],
      "headers": {
        "set": {
          "anthropic-version": "2023-06-01",
          "anthropic-dangerous-direct-browser-access": "true"
        }
      }
    },
    "cors": {
      "allow_origins": "https://YOUR-OPENWEBUI-DOMAIN",
      "allow_methods": "GET,POST,OPTIONS",
      "allow_headers": "Authorization,Content-Type,Accept,Origin,x-api-key,anthropic-version,anthropic-dangerous-direct-browser-access",
      "max_age": 3600,
      "expose_headers": "Content-Type",
      "allow_credential": false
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
