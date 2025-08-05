# retell-signature-verify

A Cloudflare Worker that securely verifies Retell AI webhook signatures and forwards validated requests to n8n workflows.

## Features

- ✅ Cryptographic signature verification using Retell AI's webhook secret
- ✅ Replay attack protection with configurable time windows
- ✅ Optional IP allowlisting for additional security
- ✅ Secure forwarding to n8n with bearer token authentication
- ✅ Comprehensive error handling and logging

## Environment Variables

### Required Variables

**RETELL_WEBHOOK_SECRET** (Secret)
- The webhook API key from Retell AI (must have "Webhook" badge)
- Found in: Retell Dashboard > Keys > API Keys > "Secret Key" with blue "Webhook" label
- NOT the regular API key used for API calls

**N8N_WEBHOOK_URL** (Plaintext)
- Your n8n webhook endpoint URL
- Example: `https://your-n8n-instance.com/webhook/retell-data`

**N8N_AUTH_TOKEN** (Secret)
- Strong random token for n8n authentication (32+ characters recommended)
- Generate with: `openssl rand -base64 32`
- Configure in n8n: Authentication > Header Auth > Authorization: Bearer {token}

### Optional Variables

**ALLOWED_IPS** (Plaintext, optional)
- Comma-separated list of allowed IP addresses
- Example: `"100.20.5.228"` (Retell's official IP)
- Leave empty to allow all IPs (signature verification still required)

**REPLAY_WINDOW_MINUTES** (Plaintext, optional)
- Time window for replay attack protection in minutes
- Default: 5 minutes
- Increase if you have clock sync issues between systems

## Deployment

This worker is designed to be deployed on Cloudflare Workers. Configure the environment variables in your Cloudflare dashboard and deploy the `worker.js` file.

## Security

This implementation follows security best practices:
- Cryptographic signature verification prevents unauthorized requests
- Replay attack protection prevents request reuse
- Optional IP allowlisting for additional network-level security
- Secure token-based authentication with n8n
