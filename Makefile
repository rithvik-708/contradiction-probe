# Dev helpers. setcap is wiped on every rebuild, so `dev` re-applies it each time.
BIN := target/debug/probe
CAPS := cap_net_raw,cap_net_bind_service=+ep

.PHONY: dev build web test lint release

build:
	cargo build

dev: build
	sudo setcap $(CAPS) $(BIN)
	$(BIN) --iface lo --http-port 8080 --log info,probe=debug

web:
	cd web && npm install --no-fund --no-audit && npm run typecheck && npm run build

test:
	cargo test

lint:
	cargo fmt --check
	cargo clippy --all-targets -- -D warnings

release:
	cargo build --release
