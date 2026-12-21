ChatGPT route for apisix

```json
{
  "uri": "/openai/*",
  "plugins": {
    "proxy-rewrite": {
      "regex_uri": [
        "^/openai/(.*)",
        "/v1/$1"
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
      "api.openai.com:443": 1
    }
  }
}
```
