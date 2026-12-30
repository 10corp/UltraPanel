# UltraPanel Server Module for WHMCS

Provisions **Shared Hosting Accounts** (`account`) and **Reseller Accounts** (`reseller`) in UltraPanel from WHMCS using HMAC-SHA256 signed requests (`/api/v1/provisioning/*`).

## Installation

1. Copy `integrations/whmcs/ultrapanel/` into `<whmcs_root>/modules/servers/ultrapanel/`.
2. Ensure PHP has `ext-curl` and `ext-json` enabled.

## Connect UltraPanel

1. In UltraPanel, open **Billing**, create a new integration of type **WHMCS**, and copy the **Integration ID (UUID)** and **Billing key (`opbk_...`)**.
2. In WHMCS, go to **System Settings → Servers → Add New Server**:
   - **Hostname:** UltraPanel hostname (e.g. `panel.example.com`)
   - **Type / Module:** `UltraPanel`
   - **Username:** Integration ID (UUID copied from UltraPanel)
   - **Access Hash:** Billing key (`opbk_...`)
   - **Secure:** Checked (HTTPS), plus **Port** (e.g. `8443` / `8090` if non-standard)
   - Click **Test Connection** (`GET /api/v1/provisioning/ping`).

## Product Configuration (`Module Settings`)

- **Plan Name:** Exact Plan name (for shared hosting) or Reseller Package name (for resellers) in UltraPanel.
- **Account Type:** `account` (shared hosting tenant) or `reseller` (reseller account).
- **Node Hostname (Optional):** Pin a specific `web` node hostname, or leave blank for automatic placement.

## Supported Features

- `CreateAccount` (`POST /api/v1/provisioning/accounts`)
- `SuspendAccount` & `UnsuspendAccount` (`POST .../suspend`, `POST .../unsuspend`)
- `ChangePackage` (`PUT .../plan`) & `ChangePassword` (`PUT .../password`)
- `TerminateAccount` (`DELETE /api/v1/provisioning/accounts/{external_id}`)
- `ServiceSingleSignOn` (`POST .../login-link`, works for both customer `/my` and reseller `/r` SSO)

## Testing Without WHMCS

```bash
php integrations/whmcs/tests/run.php
```
