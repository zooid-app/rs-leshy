.PHONY: gates bench scenarios
gates:
	./scripts/checks.sh
	cargo fmt --all -- --check
	cargo clippy --all-targets --locked -- -D warnings
	cargo test --locked
	$(MAKE) scenarios

scenarios:
	cargo build --release --locked
	python3 scripts/scenarios.py

bench:
	./scripts/bench.sh
