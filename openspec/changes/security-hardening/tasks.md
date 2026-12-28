## 1. Specs

- [x] 1.1 Write the security-hardening change artifacts

## 2. Request path

- [x] 2.1 Validate Host and content framing and reject CONNECT
- [x] 2.2 Strip non-WebSocket upgrade and forwarding spoof headers and append the peer address
- [x] 2.3 Fix trusted-hop parsing, IPv4-mapped normalisation and private peer flagging
- [x] 2.4 Add the idle timeout to trap body reads
- [x] 2.5 Keep WebSocket tunnels and completed connection tasks within connection limits
- [x] 2.6 Release delayed slots on cancellation

## 3. State and replies

- [x] 3.1 Bound sequence, detector and catch-ring state and check trusted fingerprint hops
- [x] 3.2 Escape or restrict reflected path data
- [x] 3.3 Add the form-proof cookie only on success or redirect and never when upstream sets session_proof

## 4. Verification

- [x] 4.1 Run unit tests, linters and checks
- [x] 4.2 Verify the binary against a real upstream
