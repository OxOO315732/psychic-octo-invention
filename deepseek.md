Deepseek route for apisix

```json
{
  "uri": "/deepseek/*",
  "plugins": {
    "proxy-rewrite": {
      "regex_uri": [
        "^/deepseek/(.*)",
        "/$1"
      ]
    },
    "cors": {
      "allow_origins": "https://YOUR-OPENWEBUI-DOMAIN",
      "allow_methods": "GET,POST,OPTIONS",
      "allow_headers": "Authorization,Content-Type",
      "max_age": 3600
    }
  },
  "upstream": {
    "type": "roundrobin",
    "scheme": "https",
    "nodes": {
      "api.deepseek.com:443": 1
    }
  }
}
```
