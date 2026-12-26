# Okta REST API Special Agent

A Checkmk extension that monitors an Okta tenant, so a stopped directory agent, an expiring certificate or an attack on an account raises an alert instead of waiting to be found in the Admin Console.

## Why this exists

Okta sits in front of most of the applications a company uses, and much of what goes wrong there goes wrong quietly. A directory agent stops, and changes in Active Directory no longer reach Okta. A SAML signing certificate runs out, and one application stops accepting sign-ins. Someone guesses passwords through the night. The Admin Console shows each of these on a different page, to whoever happens to look, and that does not scale across a fleet of tenants.

This extension reads that state through the Okta API and turns it into services with thresholds, graphs and the names of the accounts and applications affected. One Checkmk host stands for one Okta tenant. Services are only created for things the tenant has, so a tenant without directory agents or custom domains gets no services for them.

Okta limits how many API calls a tenant accepts, and other integrations share that limit. The extension therefore reads each kind of data only as often as it needs, about 45 calls an hour by default, and reports its own usage as a service.

## What it monitors

- **Directory agents**: one service per Active Directory, LDAP, IWA, MFA, on premises provisioning, Radius or RUM agent, with the status Okta reports, the agent version, failed updates and the time since the last connection, and one service per agent pool
- **Account status**: accounts locked out right now, and suspended, password expired and in recovery accounts, named in the details
- **Brute force and password spray**: failed sign-ins in the last hour, judged separately for many failures against one account and for one address trying many accounts
- **Suspicious activity**: ThreatInsight detections, identity risk detections, high risk sign-ins and activity reported by users, each with its own count and thresholds
- **Sign-in failures**: failed second factors and failed application sign-ins
- **Provisioning failures**: accounts and passwords Okta could not create, update or remove in an application, with an ignore list for known failures
- **API tokens**: time until the next token expires
- **Application signing keys**: time until the certificate each SAML application signs with expires. Old keys left over from a rotation are ignored
- **Custom domains and identity providers**: certificate expiry and status, one service each
- **Event hooks and log streams**: hooks that are not verified and streams that are not active
- **Tenant posture**: org status, ThreatInsight setting, Okta Support access and behaviour detection rules
- **API rate limits**: calls made by Checkmk in the last hour, the lowest budget left, and limits that anything in the tenant ran into

Log based services list their latest events in the details, with time, account, source address and reason.

## Example services

```
Okta AD DC01                    OK    Status: OPERATIONAL, Version 3.24.0
Okta Agent pool example.local   OK    Status: OPERATIONAL, 2 agent(s), Disrupted: 0
Okta account status             OK    Locked out now: 0, Suspended: 1, Password expired: 0, In recovery: 0
Okta API rate limits            OK    Checkmk API calls in the last hour: 21, Lowest budget left: 93.33%, Tenant limit events in 24h: 0
Okta API tokens                 OK    2 token(s), Soonest expiry (Checkmk): 29 days 23 hours
Okta application signing keys   OK    39 SAML app(s) checked, Soonest expiry (Microsoft Office 365): 3 years 228 days
Okta brute force indicators     OK    Failed sign-in attempts in the last 1h: 0
Okta provisioning failures      WARN  Failures in the last 24h: 8 (warn at 1), Google Workspace: 8
Okta sign-in failures           OK    MFA failures: 0, Application SSO failures: 0, last 24h
Okta suspicious activity        OK    ThreatInsight detections (switched off): 0, Identity risk detections: 0, High risk sign-ins: 0, User reports: 0, last 24h
Okta tenant posture             OK    Org: ACTIVE, ThreatInsight: none (switched off)
```

## Graphing

- **Directory agents**: time since the last connection, per agent.
- **Agent pools**: total, disrupted and inactive agents, per pool.
- **Expiry**: time until expiry of API tokens, SAML signing keys, custom domain certificates and identity provider certificates, with a perfometer for certificates.
- **Account status**: locked out, suspended, password expired and in recovery accounts.
- **Suspicious activity**: ThreatInsight detections, identity risk detections, high risk sign-ins and user reports.
- **Sign-in failures**: MFA failures and application SSO failures.
- **Brute force**: failed attempts, accounts affected and source addresses.
- **Provisioning failures**: failures that are not ignored by rule.
- **API rate limits**: lowest budget left with a perfometer, API calls made by Checkmk, and tenant limit events.
- **Event hooks**: active hooks.

Services with no metrics: Okta tenant posture, Okta Log stream.

## Data source

The Okta Admin Management API, authenticated with an API token. Endpoints used are the agent pools, users by status, the System Log, applications and their signing keys, API tokens, domains, identity providers, event hooks, log streams, the org settings, the ThreatInsight configuration and the behaviour detection rules. All access is read only.

Data is cached on the Checkmk site and read again at these intervals, each of which can be changed in the agent rule:

| Data | Read from Okta |
|---|---|
| Directory agents and pools, locked out accounts | every 5 minutes |
| Attacks and breached passwords, brute force analysis | every 10 minutes |
| MFA, SSO and provisioning failures, high risk sign-ins, identity risk, user reports, rate limit events | every 30 minutes |
| Suspended, password expired and in recovery accounts, event hooks, log streams | every hour |
| API tokens, custom domains, identity providers, tenant posture, SAML applications and signing keys | every 24 hours |

A longer interval delays an alert but does not lose log events, because every search covers the whole lookback window and the log is read at least once per window. A failed read is repeated after 5 minutes, or after an hour if the token is not allowed to read the data. No credential is written to the cache.

## Requirements

- Checkmk 2.3.0 or later, up to 2.5
- Outbound HTTPS from the Checkmk site to the Okta org
- One Checkmk host per Okta tenant

### Required permissions

An Okta API token has the permissions of the account that created it. Use a dedicated service account, so the token is not tied to a person:

1. Create the account under Directory, People.
2. Give it the **Read-Only Administrator** role under Security, Administrators.
3. Sign in as that account and create the token under Security, API, Tokens.

The Read-Only Administrator role covers everything except log streams and the Okta Support access setting. Nothing breaks without them: the log stream services are not created, and the posture service says what it cannot see.

A token expires after 30 days without use, and regular polling keeps it alive. It stops working when its account is deactivated.

The token is handled through the Checkmk password store and is never placed on the process argument list.

## Installation

```
mkp add okta_health-1.0.0.mkp
mkp enable okta_health 1.0.0
omd restart apache
```

## Configuration

Create a host for the tenant with no IP address, and set it to use configured API integrations. Create a rule under Setup, Agents, Other integrations, Okta, with the org host, for example acme.okta.com, and the API token. Then run a service discovery.

The first service discovery shows only some of the SAML applications as checked. Signing keys cost one call per application, so they are read a few at a time and the rest follow within minutes.

The agent rule also sets how often each kind of data is read, the System Log lookback window, the brute force window, which data to collect, and an additional System Log filter that is counted as a service of its own.

### Thresholds

No further rule is needed. These defaults can be changed or switched off under Setup, Service monitoring rules, search for Okta:

| Rule | Default |
|---|---|
| Okta directory agent | Degraded or inactive WARN, disrupted CRIT, outdated version WARN, failed update WARN, last connection 15 minutes WARN and 60 minutes CRIT |
| Okta agent pool | Same states as the agents, disrupted agents 1 WARN and 2 CRIT, inactive agents 1 WARN and 3 CRIT, empty pool WARN |
| Okta account status | Locked out 1 WARN and 2 CRIT, the other states are only counted |
| Okta brute force indicators | One account 10 WARN and 25 CRIT, accounts tried from one address 5 WARN and 15 CRIT, all failures 100 WARN and 500 CRIT |
| Okta suspicious activity | Attack CRIT, breached password WARN, high identity risk CRIT, medium identity risk WARN, high risk sign-ins 1 WARN, user reports 1 WARN |
| Okta sign-in failures | MFA failures 20 WARN, application SSO failures 20 WARN |
| Okta provisioning failures | 1 WARN, nothing ignored |
| Okta API tokens | 14 days WARN, 7 days CRIT |
| Okta application signing keys | 30 days WARN, 14 days CRIT |
| Okta domain and identity provider certificates | 30 days WARN, 14 days CRIT |
| Okta API rate limits | Budget left 40 percent WARN and 20 percent CRIT, tenant limit events 1 WARN |
| Okta event hooks, Okta log streams | Unverified or inactive WARN |
| Okta tenant posture | Okta Support access WARN |
| Okta custom event filter | Only counted |

A token or certificate that has already expired is always CRIT.

### Known provisioning failures

Some provisioning failures cannot be fixed, for example when the account Okta uses in an application may not change the password of an administrator there. Add these to **Ignore known failures** in the rule Okta provisioning failures, by application, by account, or both. Everything else still alerts, and ignored failures stay visible in the service details.

### Reading data again right away

After a fix, such as a renewed certificate, a service stays as it is until the next read. To read everything again, delete the cache as the site user:

```
rm -r ~/tmp/check_mk/okta_health
```

## Limitations

Locked out accounts and directory agents are a snapshot. A problem that comes and goes between two reads is not seen.

Okta raises ThreatInsight detections only while ThreatInsight is switched on. If it is off, the service says so next to the count, and a zero there does not mean the tenant is quiet.

Identity risk detections need Okta Identity Threat Protection. Without it the count stays at zero.

Okta provides no count for users, so accounts are read page by page up to a page cap set in the agent rule. The same cap applies to log searches. Where a result reaches the cap, the service says that the true number is higher.

Service details name accounts and source addresses. Consider who can see the host in Checkmk. Event times are shown in UTC.

## Validated

Validated in multiple production Okta tenants, with and without Active Directory agents, with ThreatInsight on and off, and with SAML applications. Active Directory agent version 3.24.

Custom domains, identity providers, event hooks and log streams are implemented from the Okta API documentation.

## Version history

- **1.0.0**: initial public release

## Author

Sher Zaman

- Email: sher[at]sherz[dot]dev
- Website: https://sherz.dev
- LinkedIn: https://www.linkedin.com/in/sher-zaman-95b008114/

## License

GPL-2.0-only
