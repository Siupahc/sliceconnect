SHELL := cmd.exe

.PHONY: build run fmt lint test vet dist clean

BINARY := sliceconnect.exe
VERSION ?= dev

build:
	powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build.ps1 -Version $(VERSION)

run: build
	.\$(BINARY)

fmt:
	gofmt -w .

lint:
	golangci-lint run ./...

test:
	go test -race ./...

vet:
	go vet ./...

dist:
	powershell -NoProfile -ExecutionPolicy Bypass -File scripts\build.ps1 -Version $(VERSION) -Package

clean:
	if exist $(BINARY) del /f /q $(BINARY)
	if exist cmd\sliceconnect\rsrc_windows_amd64.syso del /f /q cmd\sliceconnect\rsrc_windows_amd64.syso
	if exist dist rmdir /s /q dist
