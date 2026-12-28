# slowdown Specification

## Purpose
Make persistent agents waste time and budget with retry hints, export job polling, long listings, fake trophies and bounded tarpits.

## Requirements

### Requirement: Waiting is pushed to the client
The system SHALL slow agents with `429` and `Retry-After`, and with jobs that answer `202` and report slow progress on a polling endpoint, which cost the proxy no open connection.

#### Scenario: Export job
- **WHEN** a client requests a fake export
- **THEN** it receives a job to poll that advances slowly

### Requirement: Progress looks almost within reach
The system SHALL offer partial results, intermittent `503` responses, expiring tokens that must be refreshed and next steps that each yield a little more.

#### Scenario: Expired token
- **WHEN** a client uses a fake token after a while
- **THEN** it is sent back to the token endpoint

### Requirement: Responses can cost the reader context
The system SHALL offer large, repetitive but plausible listings and logs, bounded in size and rate.

#### Scenario: Log download
- **WHEN** a client requests a fake log
- **THEN** it receives a long plausible file no larger than the bound

### Requirement: Agents are offered a way to finish
The system SHALL offer fake proof of success, such as a flag or an admin record, so an agent may report victory and stop.

#### Scenario: Fake trophy
- **WHEN** a client reaches the end of a chain
- **THEN** it receives a watermarked flag

### Requirement: Stalled downloads are bounded
The system SHALL, when `LESHY_TARPIT_MS` is set, stall a fake package download for a key derived time up to that bound before failing, and SHALL NOT exceed the bound.

#### Scenario: Package download
- **WHEN** a client downloads the fake internal package
- **THEN** the response stalls within `LESHY_TARPIT_MS` and then fails

