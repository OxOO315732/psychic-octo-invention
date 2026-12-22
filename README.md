# Enterprise AI Security Gateway

The project can be documented as an Enterprise AI Security Gateway: employees use their own Gemini API keys in Open WebUI, while all Gemini API requests pass through Apache APISIX.

When an organization blocks AI usage, an alternative solution is to provide employees with controlled access to AI through an API Gateway. Configure routes for different AI providers, allowing employees to use third-party AI services securely. Sensitive data will be masked before being sent to external AI providers, reducing the risk of data leaks and providing centralized management and monitoring of third-party AI usage.

The key architectural principle is:
- Open WebUI: User interface and management of individual connections.
- APISIX: Central API gateway and traffic entry point.
- Google Gemini: External AI provider.
- Users: Each employee supplies their own Gemini API key.
- Traffic flow: Open WebUI → APISIX → Internet.

<p align="center">
  <img src="docs/image4.png" width="500">
</p>


Don't forget to enable WebSocket in this configuration.

```json
{
  "uri": "/gemini/*",
  "plugins": {
    "proxy-rewrite": {
      "regex_uri": [
        "^/gemini/(.*)",
        "/v1beta/openai/$1"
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
      "generativelanguage.googleapis.com:443": 1
    }
  }
}
```

All results shown below were tested in VirtualBox and Proxmox VE.

Before running the code, execute script.sh to generate API keys for production.

<p align="center">
  <img src="docs/image2.png" width="500">
</p>

![alt text](docs/image.png)

![alt text](docs/image3.png)
