# SentinelFlow Threat Hunter

SentinelFlow is a Vercel-ready autonomous cybersecurity threat hunting dashboard. It runs directly in the browser and includes a working demo pipeline:

- Detection Agent monitors SIEM-style logs
- Triage Agent prioritizes alerts
- Investigation Agent maps the attack path
- Mitigation Agent proposes response actions
- Reporting Agent produces a SOC notification

## Deploy

This project is static, so Vercel can deploy it from the repository root.

```bash
vercel --prod
```

No local editor is required after deployment; open the Vercel URL in a browser.
