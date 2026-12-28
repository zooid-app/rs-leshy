## ADDED Requirements

### Requirement: Form-proof cookies are scoped safely
The system SHALL add its session_proof cookie only on successful or redirect responses and SHALL NOT add it when the upstream response already sets a cookie named session_proof, regardless of other Set-Cookie headers.

#### Scenario: Upstream sets another cookie
- **WHEN** an upstream form route returns 200 with Set-Cookie for another name
- **THEN** the response also receives the leshy proof cookie

#### Scenario: Upstream error response
- **WHEN** an upstream form route returns 404 or 500
- **THEN** the response does not receive a proof cookie

#### Scenario: Upstream sets session_proof
- **WHEN** an upstream form route already sets a session_proof cookie
- **THEN** no duplicate proof cookie is added
