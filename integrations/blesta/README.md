# UltraPanel Module for Blesta

Provisions **Shared Hosting Accounts** and **Reseller Accounts** in UltraPanel from Blesta using HMAC-SHA256 signed requests (`/api/v1/provisioning/*`).

## Installation

1. Copy `integrations/blesta/ultrapanel/` into `<blesta_root>/components/modules/ultrapanel/`.
2. Ensure PHP has `ext-curl` and `ext-json` enabled.
3. In Blesta, go to **Settings → Company → Modules → Available**, find **UltraPanel**, and click **Install**.

## Connect UltraPanel

1. In UltraPanel, open **Billing**, create a new integration of type **Blesta**, and copy the **Integration ID (UUID)** and **Billing key (`opbk_...`)**.
2. In Blesta, open **Settings → Company → Modules → Installed → UltraPanel → Manage → Add Server**:
   - **Panel Hostname:** UltraPanel hostname (e.g. `panel.example.com`)
   - **Use HTTPS:** checked (recommended in production)
   - **Billing Integration ID:** UUID copied from UltraPanel
   - **Billing Key:** `opbk_...` secret copied from UltraPanel
   Blesta immediately calls `GET /api/v1/provisioning/ping` to verify connectivity and signature verification.

## Packages

### Shared Hosting Package
- **Account Type:** `Hosting Account`
- **UltraPanel Plan / Reseller Package:** Exact Plan name or UUID configured under **Plans** in UltraPanel (e.g. `Pro`)
- **Target Node Hostname (optional):** Leave blank to auto-select the least loaded ready `web` node.

### Reseller Hosting Package
- **Account Type:** `Reseller Account`
- **UltraPanel Plan / Reseller Package:** Exact Reseller Package name or UUID configured under **Resellers** in UltraPanel.

## Features Supported

- Automatic provisioning (`POST /api/v1/provisioning/accounts`, idempotent on retries)
- Suspend & unsuspend (`POST .../suspend`, `POST .../unsuspend`)
- Upgrade / downgrade Plan or Reseller Package (`PUT .../plan`)
- Terminate (`DELETE /api/v1/provisioning/accounts/{external_id}`)
- Password reset (`PUT .../password`)
- One-Click Single Sign-On login links for both customers (`/my`) and resellers (`/r`) via `POST .../login-link`

## Testing Without Blesta

Run the standalone CLI & HTTP mock test suite:

```bash
php integrations/blesta/tests/run.php
```
