APP_NAME := dns_scan
CMD_PATH := ./cmd/dns_scan

.PHONY: build run test clean

build:
	go build -o $(APP_NAME) $(CMD_PATH)

run:
	go run $(CMD_PATH)

test:
	go test ./...

clean:
	rm -f $(APP_NAME) $(APP_NAME).exe
