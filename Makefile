.PHONY: test vet build clean

test:
	go test ./...

vet:
	go vet ./...

build:
	mkdir -p dist
	go build -trimpath -o dist/sslguard-server ./cmd/server
	go build -trimpath -o dist/sslguard-agent ./cmd/agent

clean:
	rm -rf dist
