.PHONY: build test vet bench py-sync py-test py-lint clean

BINARY := bin/mcp-guard

build:
	go build -o $(BINARY) ./cmd/mcp-guard

test:
	go test -race ./...

vet:
	go vet ./...

bench:
	go test -bench=. -benchmem ./...

py-sync:
	cd py && uv sync

py-test:
	cd py && uv run pytest

py-lint:
	cd py && uv run ruff check .

clean:
	rm -rf bin/ coverage.txt traces/
