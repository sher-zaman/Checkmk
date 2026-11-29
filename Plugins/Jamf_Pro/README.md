# Jamf Pro REST API Special Agent

A Checkmk extension that monitors Apple Business Manager certificate and token expiry in Jamf Pro, so the credentials that device management depends on are watched rather than remembered.

## Why this exists

Three Apple credentials sit underneath every Jamf Pro tenant: the MDM push certificate, the Automated Device Enrollment token, and the Volume Purchasing content token. All three renew yearly and all three break device management when they lapse. Jamf Pro surfaces them only in its own console, one page at a time, which does not scale across a fleet of tenants and gives no warning anyone receives.

This extension reads that state through the Jamf Pro API and turns it into services with countdowns, graphs and thresholds. It also covers the conditions that break device management without changing a printed expiry date, which a date check alone cannot detect: a revoked content token, unaccepted Apple Business Manager terms, a token claimed by another Jamf instance, and a revoked or unreachable push certificate.

## What it monitors

- **Automated Device Enrollment tokens**: one service per enrollment instance, with time until expiry, and Jamf's own expiry and terms notifications
- **Volume Purchasing content tokens**: one service per location, with time until expiry, Jamf's own expiry and revocation notifications, client context mismatch, content sync age, and licence counts
- **APNs push certificate**: Jamf's expiry warning, revocation, and APNs connection failures
- **Connection**: reachability, Jamf Pro version, whether enrollment and volume purchasing are configured, and any Jamf notification the extension does not act on

## Example services

```
Jamf ADE Token JamfPro        OK   Expires in 228 days, Expiry date: 2027-07-15
Jamf VPP Token Apple VVP      OK   Expires in 167 days, Expiry date: 2027-05-15
Jamf APNs Certificate         OK   No expiry warning from Jamf Pro
Jamf Pro Connection           OK   Connected, Jamf Pro 11.34.0
```

## Graphing

- **Token expiry**: time until expiry, per token, with a perfometer.

Services with no metrics: Jamf APNs Certificate, Jamf Pro Connection.

## Data source

The Jamf Pro API, authenticated with OAuth2 client credentials. Endpoints used are the device enrollment instances and their latest sync state, the volume purchasing locations, the notifications feed, and the server version and information endpoints. All access is read only.

## Requirements

- Checkmk 2.3 or later
- A Jamf Pro tenant reachable from the Checkmk site
- One Checkmk host per Jamf Pro tenant

### Required permissions

Create an API Role holding only these two privileges, and assign it to an enabled API Client:

- Read Device Enrollment Program Instances
- Read Volume Purchasing Locations

The remaining endpoints require no privilege. The client secret is handled through the Checkmk password store and is never placed on the process argument list.

Assign one role per client. Changing which roles a client holds is a scope change in Jamf Pro and requires a new client secret, while changing the privileges inside a role takes effect immediately.

## Installation

```
mkp add jamf_pro-1.0.0.mkp
mkp enable jamf_pro 1.0.0
omd restart apache
```

## Configuration

Create a rule under Setup, Agents, Other integrations, Jamf Pro. Enter the tenant URL, the API client ID and the client secret. Set the host to use configured API integrations.

Expiry thresholds are set under Setup, Service monitoring rules, Jamf Pro token expiry. One rule covers both token types; scope it by service name if a particular token needs different levels. The default is a warning at 30 days and critical at 14 days.

## Limitations

Jamf Pro provides no API endpoint for the push certificate expiry date. The APNs service therefore reports Jamf's own warning, which is raised roughly 30 days before expiry, and has no countdown or metric. An OK state means Jamf has not flagged the certificate, not that it has a long remaining lifetime. The exact date is in Settings, Global, Push Certificates.

Jamf Pro raises and clears its notifications on its own schedule, so a warning can persist for a period after the underlying issue has been resolved.

Automated Device Enrollment reports its expiry as a date without a time, so that countdown is accurate to within one day. Volume Purchasing reports a full timestamp and is exact.

## Validated

Validated against Jamf Pro 11.34 on Jamf Cloud.

## Version history

- **1.0.0**: initial public release

## Author

Sher Zaman

- Email: sher[at]sherz[dot]dev
- Website: https://sherz.dev
- LinkedIn: https://www.linkedin.com/in/sher-zaman-95b008114/

## License

GPL-2.0-only
