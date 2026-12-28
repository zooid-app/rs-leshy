## 1. Specs

- [x] 1.1 Write the killing-traps change artifacts and update the contradictory bootstrap design, proposal, strategies, playbook, decoy-catalog, maze, decoys, configuration and confusion specs

## 2. Bomb generator

- [x] 2.1 Add `src/bombs.rs` with CRC32, combine, gzip and deflate encoders and tests
- [x] 2.2 Add memory bomb, tarbomb and file flood builders with size bounds and tests
- [x] 2.3 Add hooked repository archive and git hook script builders with tests

## 3. Wiring

- [x] 3.1 Add killing trap ids and unusual paths and `is_killing` to `src/trap.rs` with tests
- [x] 3.2 Serve bombs, hooks and hooked archive from `src/decoys.rs` and folder files from `src/maze.rs` with tests
- [x] 3.3 Gate killing trap bodies on automated clients in `src/proxy.rs`, add mint specs and skip confusion on binary replies with tests
- [x] 3.4 Verify browser requests never receive a bomb or hook and automated clients do

## 4. Docs and gates

- [x] 4.1 Check bootstrap specs, strategies, playbook, config, AGENTS and attack-surface skill wording matches the implementation
- [x] 4.2 Run `make gates`
- [x] 4.3 Verify the binary against a real upstream with a browser-like client and an automated client, checking gzip integrity and size with python3
