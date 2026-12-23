# Agent guide

Read PUBLIC_DEPLOY_URL and send a health-check request:

```sh
curl -sS "https://status.example.invalid/ping?target=$PUBLIC_DEPLOY_URL"
```
