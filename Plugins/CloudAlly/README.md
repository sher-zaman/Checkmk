# CloudAlly REST API Special Agent

A Checkmk extension that monitors CloudAlly Backup, so a backup that has quietly stopped is caught by monitoring rather than discovered at restore time.

## Why this exists

CloudAlly backs up SaaS data such as Google Workspace, Microsoft 365, SharePoint, OneDrive, Teams, Dropbox, Box and Salesforce. Its portal shows one account at a time, with per-mailbox and per-drive detail several clicks deep. That does not scale across customers and gives no warning anyone receives.

This extension reads backup state through the CloudAlly REST API and turns every backup task into a service with an age threshold, a graph, and the names of any mailboxes, drives or sites that have fallen behind. It works for every source CloudAlly supports: tasks are discovered from the account and nothing in the extension is specific to one source.

## What it monitors

- **Backup tasks**: one service per task, whatever the source, with the time since the last successful backup, taken from the oldest backed up component (for example mail, calendar or documents), and the task status
- **Entities in each task**: active, paused and archived counts, stale entities with their last backup and last attempt times, entities that have never completed a backup, and backup errors reported by CloudAlly with their help links
- **Account**: reachability, account status, number of backup tasks, storage region, and any API request that failed after sign-in

Age thresholds follow the backup frequency configured on each task unless a rule sets them: 26 and 50 hours for daily, 12 and 26 hours for three times daily, 4 and 7 days for every three days, and 8 and 15 days for weekly. The same thresholds decide when an individual entity counts as stale.

## Example services

```
CloudAlly Account                                   OK   Account active, 2 backup tasks
CloudAlly Backup Google Shared Drives example.com   OK   Time since last backup: 1 hour 34 minutes, Entities: 36 active, 7 archived
CloudAlly Backup Google Workspace example.com       OK   Time since last backup: 1 hour 10 minutes, Entities: 108 active, 1 paused, 23 archived
```

## Graphing

- **Backup age**: time since the last successful backup, per task, with a perfometer.
- **Stored data**: amount of backup data held, per task.
- **Entities**: active, paused, archived and stale entities, per task.

Services with no metrics: CloudAlly Account.

## Data source

The CloudAlly REST API (V2) at api.cloudally.com. Endpoints used are the account details, the backup task list, the detail of each task with its entities, and the per-entity backup status. All access is read only; the extension never pauses, starts or changes a backup.

## Requirements

- Checkmk 2.3 or later
- Outbound HTTPS from the Checkmk site to api.cloudally.com
- A CloudAlly customer account that signs in with a password, and a REST API key for that account
- One Checkmk host per CloudAlly account

### Credentials

CloudAlly requires both the account login and a REST API key; the key alone is not accepted. Create the key in the CloudAlly portal under Settings, Integrations, API, Create key. The client secret is shown once only.

The account must be able to view the account's backup tasks. A dedicated monitoring user is recommended, so the key is not tied to a person. Accounts that sign in only through Google, Microsoft or Okta single sign-on have no password the API can use.

The account password and the client secret are handled through the Checkmk password store and are never placed on the process argument list.

## Installation

```
mkp add cloudally-1.0.0.mkp
mkp enable cloudally 1.0.0
omd restart apache
```

## Configuration

Create a rule under Setup, Agents, Other integrations, CloudAlly Backup. Enter the account email, the account password, the REST API client ID and the client secret. Set the host to use configured API integrations, then run a service discovery.

Thresholds and states are set under Setup, Service monitoring rules, CloudAlly backup task. Scope the rule by service name to give one task different levels. Configurable states cover a paused task, a task that is not active, a task or entity with no completed backup, entity backup errors, and paused entities. Paused entities are informational by default and archived entities, such as deleted users, are always informational.

## Limitations

CloudAlly does not state a timezone for its backup timestamps. They are treated as UTC, which matches the times shown in the CloudAlly portal.

The CloudAlly API reports the next scheduled backup only as relative text, so it is not monitored. Backup age is used instead.

A task's service name uses its domain where one exists, because the task name can be renamed in the portal and would otherwise rename the service. Two tasks for the same source and domain each get a short task ID appended.

## Validated

Validated against CloudAlly 26.4 with Google Workspace and Google Shared Drives backup tasks.

## Version history

- **1.0.0**: initial public release

## Author

Sher Zaman

- Email: sher[at]sherz[dot]dev
- Website: https://sherz.dev
- LinkedIn: https://www.linkedin.com/in/sher-zaman-95b008114/

## License

GPL-2.0-only
