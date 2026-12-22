.PHONY: gates bench
gates:
	./scripts/checks.sh
	cargo fmt --all -- --check
	cargo clippy --all-targets --locked -- -D warnings
	cargo test --locked

bench:
	./scripts/bench.sh
