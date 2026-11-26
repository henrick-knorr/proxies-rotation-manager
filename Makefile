.PHONY: fmt test build run

fmt:
	gofmt -w $$(find . -name '*.go' -not -path './vendor/*')

test:
	go test ./...

build:
	CGO_ENABLED=0 go build -trimpath -o bin/proxy-rotation-manager ./cmd/proxy-rotation-manager

run:
	go run ./cmd/proxy-rotation-manager
