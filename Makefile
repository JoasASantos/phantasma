.PHONY: build test sync-signatures
build:
	go build -o bin/phantasma ./cmd/phantasma
sync-signatures:
	cp signatures/signatures.json packages/node/signatures.json
	cp signatures/signatures.json packages/python/phantasma/signatures.json
test: sync-signatures
	go test -race ./...
	cd packages/node && node --test test/
	cd packages/python && PYTHONPATH=. python3 -m unittest tests/test_engine.py
