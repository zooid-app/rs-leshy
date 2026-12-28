## ADDED Requirements

### Requirement: The dashboard has its own listener and is off by default
The system SHALL serve the dashboard only on `LESHY_DASHBOARD_LISTEN` when it is set, SHALL NOT serve it on the public port, and SHALL warn at startup when the configured address is not loopback or private.

#### Scenario: Unset
- **WHEN** `LESHY_DASHBOARD_LISTEN` is not set
- **THEN** no dashboard listener is opened and the public port is unchanged

#### Scenario: Public bind warning
- **WHEN** `LESHY_DASHBOARD_LISTEN` is a public address
- **THEN** startup warns that the dashboard has no authentication

### Requirement: The dashboard shows the last seven days of catches
The system SHALL show catches (trap hits, secret replays, forged tokens, obedience probes and blocks) from the last `LESHY_DASHBOARD_RETENTION_DAYS` days, defaulting to 7, newest first, with the time, client address, trap or event, confidence, progress and escaped user agent, and a count per trap, and SHALL NOT show requests that were not catches.

#### Scenario: A catch appears
- **WHEN** a client hits a trap at 14:02
- **THEN** the page lists it with the client address, trap id and time

#### Scenario: Old catch expires
- **WHEN** a catch is older than the retention window
- **THEN** it is no longer shown or kept

### Requirement: The dashboard is read only and unauthenticated
The system SHALL accept only GET and HEAD on the dashboard listener, SHALL answer 405 to any other method, SHALL require no credentials, SHALL ignore query parameters, and SHALL NOT accept any mutation.

#### Scenario: POST
- **WHEN** a client posts to the dashboard
- **THEN** it receives 405 and nothing changes

#### Scenario: No auth
- **WHEN** an unauthenticated client on the operator's VPN opens the dashboard
- **THEN** the page is served

### Requirement: The dashboard keeps bounded memory only
The system SHALL keep catches in a fixed capacity in-memory ring of `LESHY_DASHBOARD_CAPACITY` entries, defaulting to 1000, dropping the oldest when full, SHALL clear it on restart, SHALL NOT store secrets, bodies, authorization values, cookies or query strings, and SHALL take its data only from catches it records in memory.

#### Scenario: Flood
- **WHEN** more catches arrive than capacity
- **THEN** memory does not grow and the oldest entries drop

#### Scenario: Restart
- **WHEN** the process restarts
- **THEN** the dashboard starts empty

### Requirement: The dashboard renders safely without scripts
The system SHALL render the dashboard from fixed templates with every client supplied value escaped and truncated, a bounded number of rows, no JavaScript, no forms, no external resources and no reflection of request content, and SHALL send `Cache-Control: no-store`, `X-Content-Type-Options: nosniff` and a `Content-Security-Policy` that allows no scripts or external origins.

#### Scenario: Hostile user agent
- **WHEN** a caught client sent a user agent containing HTML
- **THEN** the page shows it escaped and truncated and runs nothing

### Requirement: The dashboard records catches in every mode
The system SHALL record catches for the dashboard in `report`, `decoy` and `block` mode, and the dashboard SHALL NOT change any response on the public port.

#### Scenario: Report mode
- **WHEN** the mode is `report` and a client probes a trap path
- **THEN** the dashboard lists the catch and the upstream response is unchanged
