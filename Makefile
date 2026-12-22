.PHONY: build build-all run install uninstall

BINARY=localpass
DIST=dist

build:
	mkdir -p $(DIST)
	go build -ldflags="-s -w" -o $(DIST)/$(BINARY) ./cmd/localpass
	go build -ldflags="-s -w" -o $(DIST)/localpass-nmh ./cmd/localpass-nmh

build-all:
	mkdir -p $(DIST)
	GOOS=darwin GOARCH=arm64 go build -ldflags="-s -w" -o $(DIST)/$(BINARY)-darwin-arm64 ./cmd/localpass
	GOOS=darwin GOARCH=arm64 go build -ldflags="-s -w" -o $(DIST)/localpass-nmh-darwin-arm64 ./cmd/localpass-nmh
	GOOS=darwin GOARCH=amd64 go build -ldflags="-s -w" -o $(DIST)/$(BINARY)-darwin-amd64 ./cmd/localpass
	GOOS=darwin GOARCH=amd64 go build -ldflags="-s -w" -o $(DIST)/localpass-nmh-darwin-amd64 ./cmd/localpass-nmh
	GOOS=windows GOARCH=amd64 go build -ldflags="-s -w" -o $(DIST)/$(BINARY)-windows-amd64.exe ./cmd/localpass
	GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o $(DIST)/$(BINARY)-linux-amd64 ./cmd/localpass

run:
	go run ./cmd/localpass

install:
	go build -o $(DIST)/$(BINARY) ./cmd/localpass
	./$(DIST)/$(BINARY) install

uninstall:
	./$(DIST)/$(BINARY) uninstall 2>/dev/null || go run ./cmd/localpass uninstall
