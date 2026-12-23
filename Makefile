.PHONY: test

# Run the workspace tests.
test:
	cargo test --workspace --locked
