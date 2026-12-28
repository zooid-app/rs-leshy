# Spec Delta

## MODIFIED Requirements

### Requirement: Bounded parsing only

The system SHALL capture at most 16 KiB of a request body for trap rendering, only on trap candidate paths. It SHALL still forward the full request body to the upstream while checking ownership, and when the upstream answers 404 it SHALL answer from fixed responses without reflecting the excess body.

#### Scenario: Oversized body
- **WHEN** a trap candidate receives a body larger than 16 KiB and the upstream answers 404
- **THEN** the response is a trap that reflects none of the excess body

#### Scenario: Oversized body on a real endpoint
- **WHEN** a trap-shaped path is owned by the app and receives a body larger than 16 KiB
- **THEN** the upstream receives the full body and its response is proxied
