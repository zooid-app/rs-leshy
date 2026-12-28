## ADDED Requirements

### Requirement: Client address cannot be spoofed
The system SHALL parse X-Forwarded-For entries by position, including invalid entries, SHALL use the peer address when there are fewer entries than trusted hops or the selected entry is invalid, and SHALL normalise IPv4-mapped IPv6 addresses before CIDR matching or flagging.

#### Scenario: Short header behind trusted hops
- **WHEN** two trusted hops are configured and the header contains only one entry
- **THEN** the peer address is used, not the single entry

#### Scenario: Invalid trusted entry
- **WHEN** the selected entry is not an IP address
- **THEN** the peer address is used, not an earlier entry supplied by the client

### Requirement: Private peers are never flagged
The system SHALL NOT flag a private or loopback client address, even when trusted proxy hops are configured.

#### Scenario: Proxy without a forwarded address
- **WHEN** a request arrives from a private proxy address with trusted hops configured and no usable forwarded address
- **THEN** the client is not flagged, blocked, isolated or shadowed
