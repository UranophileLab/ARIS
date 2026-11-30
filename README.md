<!--
  ARIS — Automated Repository & APK Security Inspector
  Copyright (C) 2026 UranophileLab
  SPDX-License-Identifier: GPL-3.0-or-later
-->

# ARIS — Automated Repository & APK Security Inspector

ARIS is an original Kotlin multi-module platform for scanning Android repositories and APKs, available as both:
1. A **`./aris` JVM CLI** (`:cli`)
2. A **Ktor backend service** (`:backend`) with REST APIs and **GitHub Webhook** automation (`/aris scan <apprepo>` on issues/comments)
3. A pure-Kotlin **scanning engine** (`:scanner-core`) with an AXML/ARSC binary decoder, `apksig` signature verifier, DEX/dependency library detector, and source security/secret scanner.

## Modules

- `:scanner-core` — Pure-Kotlin scanning engine (`ArisScanner`), binary `AndroidManifest.xml` decoder (`BinaryXmlDecoder`), `resources.arsc` decoder (`ArscDecoder`), APK analyzer (`ApkInspector` + `apksig`), permission catalog (`PermissionCatalog`), DEX/Gradle library detector (`LibraryDetector`), and Markdown/terminal report formatters.
- `:backend` — Ktor Netty server exposing `/health`, `/api/v1/scan`, `/api/v1/jobs`, and `/webhook/github` (verifying `X-Hub-Signature-256` and posting Markdown scan reports back to GitHub issues).
- `:cli` — CLI application powering the `./aris` script (`scan` and `server` commands).
- `:app` — Android Jetpack Compose module.

## CLI Usage

```bash
# Scan a GitHub repository (full URL or owner/repo shorthand)
./aris scan owner/repo
./aris scan https://github.com/owner/repo

# Scan a remote APK URL or local APK / directory
./aris scan https://example.com/app-release.apk
./aris scan ./app

# Output JSON or Markdown, or enforce a CI severity gate
./aris scan owner/repo --json --output report.json
./aris scan owner/repo --markdown --fail-on high

# Start the Ktor backend server
./aris server --port 8080
```

## GitHub Webhook & Backend Configuration

Environment variables for `:backend` / `./aris server`:

- `ARIS_PORT` — HTTP port (default `8080`)
- `ARIS_HOST` — Bind address (default `0.0.0.0`)
- `ARIS_AUTH_TOKEN` — Optional Bearer token protecting `/api/v1/*`
- `ARIS_WEBHOOK_SECRET` (or `GITHUB_WEBHOOK_SECRET`) — HMAC-SHA256 secret for verifying `X-Hub-Signature-256`
- `GITHUB_TOKEN` (or `ARIS_GITHUB_TOKEN`) — GitHub token with `issues:write` (or `repo`) scope to post scan reports back onto issues
- `ARIS_ALLOWED_USERS` — Comma-separated GitHub usernames allowed to trigger scans (default `*`)

### GitHub Webhook Setup

1. In your GitHub repository or organization: **Settings -> Webhooks -> Add webhook**
2. **Payload URL**: `https://<your-aris-host>/webhook/github`
3. **Content type**: `application/json`
4. **Secret**: match `ARIS_WEBHOOK_SECRET`
5. **Events**: select **Issues** and **Issue comments**
6. Comment on any issue:
   ```text
   /aris scan owner/repo
   ```
   ARIS will queue the scan and post the Markdown security report back as a reply on that issue.

## License & Copyright

Copyright (C) 2026 UranophileLab.

This project is licensed under the **GNU General Public License v3.0 or later** (`GPL-3.0-or-later`). See [LICENSE](LICENSE) for the full license text and [COPYRIGHT_TEMPLATE.txt](COPYRIGHT_TEMPLATE.txt) for file header templates.
