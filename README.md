# Nomad EFT Emulator

Test tool for **K8T-17056** — enhanced fatal Nomad error display.

## Quick Start

```bash
cd tools/nomad-emulator
npm install
npm start
```

Open **http://localhost:3001** in a browser.

## What It Does

This emulator simulates the Nomad EFT transaction lifecycle so you can:

1. **Inject specific error codes** at any step of the transaction flow
2. **Preview the fatal error screen** exactly as a cashier would see it
3. **Run full transaction scenarios** to verify error handling
4. **View transaction logs** matching the Nomad log format

## Features

### Web Dashboard (port 3001)
- **Error Injection Config** — choose which API step to fail and which error code
- **Fatal Error Preview** — live preview of the IQPOSWarning form with error details
- **Quick Error Buttons** — one-click selection for the errors from the Jira ticket
- **Transaction Log** — real-time log of all API calls and return codes
- **Error Code Reference** — complete table of all 84 Nomad error codes

### REST API
| Endpoint | Description |
|----------|-------------|
| `POST /api/configure` | Set error injection (`failAtStep`, `errorCode`, `tillNumber`) |
| `POST /api/run-scenario` | Run a complete transaction lifecycle |
| `POST /api/reset` | Reset to happy-path defaults |
| `GET  /api/state` | Current emulator configuration |
| `GET  /api/transactions` | Transaction log |
| `GET  /api/errors` | All error code mappings |
| `POST /api/in_add_invoice` | Individual API call emulation |
| `POST /api/gf_confirm` | Individual API call emulation |
| ...etc | All Nomad API functions |

### TCP Server (port 5301)
Basic TCP echo server for testing agproxy.dll connectivity.

## Testing Scenarios from K8T-17056

1. **FT_SUBSYSTEM_FAILURE (32051)** — Set failAtStep=`gf_confirm`, errorCode=`32051`
2. **FT_LIMIT_EXCEEDED (32036)** — Set failAtStep=`ft4_commit_transaction`, errorCode=`32036`
3. **FT_EXTERNAL_BREAK (32010)** — Set failAtStep=`gf_get_token_details`, errorCode=`32010`
4. **FT_INVALID_HANDLE (32028)** — Set failAtStep=`gf_confirm`, errorCode=`32028`
