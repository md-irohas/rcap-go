# File: https://github.com/md-irohas/rcap-go/blob/main/Makefile
# Description: Makefile for development (local or DevContainer).


# version to inject into the binary (git tag is the source of truth)
VERSION := $(shell git describe --tags --always --dirty)
LDFLAGS := -ldflags "-s -w -X main.Version=$(VERSION)"


# do nothing.
.PHONY: all
all:


# install (download) modules for app.
# NOTE: the libpcap runtime library must be installed to run rcap and its tests.
.PHONY: install
install:
	go mod download


# install (download) modules for dev.
# NOTE: golangci-lint should be installed as a binary, not via go install. It is pre-installed in the devcontainer.
# https://golangci-lint.run/docs/welcome/install/
.PHONY: install-dev
install-dev:
	go mod download
	@command -v golangci-lint > /dev/null || \
		echo "golangci-lint is not installed. See https://golangci-lint.run/docs/welcome/install/"


# build app.
# NOTE: Linux binaries load libpcap at runtime and do not require cgo.
.PHONY: build
build:
	CGO_ENABLED=0 go build $(LDFLAGS) -o dist/rcap .


# check formatter.
.PHONY: format
format:
	golangci-lint fmt --diff


# apply formatter.
.PHONY: format-fix
format-fix:
	golangci-lint fmt


# lint package.
.PHONY: lint
lint:
	golangci-lint run


# apply lint fixes.
.PHONY: lint-fix
lint-fix:
	golangci-lint run --fix


# check suspicious constructs with go vet.
# NOTE: Go is statically typed; type checking is done by the compiler, not by vet.
.PHONY: vet
vet:
	go vet -tags e2e ./...


# run help.
.PHONY: show-usage
show-usage:
	go run $(LDFLAGS) . -v > /dev/null
	go run $(LDFLAGS) . -h > /dev/null


# tidy go.mod and go.sum.
.PHONY: tidy
tidy:
	go mod tidy


# test package.
.PHONY: test
test:
	go test -cover -coverprofile=coverage.out ./...
	go tool cover -html=coverage.out -o coverage.html


# run end-to-end tests, which capture packets on the loopback interface.
# NOTE: sudo is required to grant CAP_NET_RAW (for live capture) to the binary only.
.PHONY: test-e2e
test-e2e:
	go build -race -o dist/rcap-e2e .
	sudo setcap cap_net_raw+ep dist/rcap-e2e
	RCAP_E2E_BIN=$(CURDIR)/dist/rcap-e2e go test -v -count=1 -tags e2e .


# clean build and coverage artifacts.
.PHONY: clean
clean:
	rm -rf dist/ coverage.out coverage.html
