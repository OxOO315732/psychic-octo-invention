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
      "allow_headers": "Authorization,Content-Type,Accept,Origin",
      "max_age": 3600,
      "expose_headers": "Content-Type",
      "allow_credential": false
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
