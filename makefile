BINARY_NAME ?= pdpi
BIN_DIR ?= bin
BINARY_PATH := $(BIN_DIR)/$(BINARY_NAME)
RULES_DIR ?= ./rules/pdpl
CONFIG_FILE ?= .pdpl.yml
TARGET ?= .
SKIP_PATH ?= *.pb.go,*_swagger.json,*_swagger.yaml,docs/swagger_v3.json
BEARER_VERSION ?= v2.1.3
BEARER_DIR ?= $(HOME)/.local/bin

.PHONY: help deps build test scan scan-diff scan-json install-bearer clean

help:
	@echo "Các lệnh khả dụng:"
	@echo "  make deps            - Đồng bộ go.mod và go.sum"
	@echo "  make build           - Build binary $(BINARY_PATH)"
	@echo "  make test            - Chạy unit test Go"
	@echo "  make scan            - Quét toàn bộ TARGET với rules và config (TARGET=. CONFIG_FILE=.pdpl.yml)"
	@echo "  make scan-diff       - Quét phần thay đổi trên branch/PR (cần có binary bearer)"
	@echo "  make scan-json       - Xuất báo cáo dạng JSON ra stdout"
	@echo "  make install-bearer  - Cài đặt Bearer CLI $(BEARER_VERSION) vào $(BEARER_DIR)"
	@echo "  make clean           - Xóa thư mục build $(BIN_DIR)"

deps:
	go mod tidy

build:
	mkdir -p $(BIN_DIR)
	go build -o $(BINARY_PATH) ./cmd/pdpi

test:
	go test -v ./...

scan: build
	./$(BINARY_PATH) --target "$(TARGET)" --rules "$(RULES_DIR)" --config "$(CONFIG_FILE)" --skip-path "$(SKIP_PATH)"

scan-diff: build
	./$(BINARY_PATH) --target "$(TARGET)" --rules "$(RULES_DIR)" --config "$(CONFIG_FILE)" --skip-path "$(SKIP_PATH)" --diff --fail-on-high

scan-json: build
	./$(BINARY_PATH) --target "$(TARGET)" --rules "$(RULES_DIR)" --config "$(CONFIG_FILE)" --skip-path "$(SKIP_PATH)" --format json

install-bearer:
	@WANT_VER="$(BEARER_VERSION:v%=%)"; \
	if command -v bearer >/dev/null 2>&1 && bearer version 2>/dev/null | grep -q "$$WANT_VER"; then \
		echo "Đã cài sẵn bearer đúng phiên bản tương thích: $$(bearer version)"; \
	else \
		echo "Đang cài đặt Bearer CLI $(BEARER_VERSION) vào $(BEARER_DIR)..."; \
		mkdir -p "$(BEARER_DIR)"; \
		curl -sfL https://raw.githubusercontent.com/Bearer/bearer/main/contrib/install.sh | sh -s -- -b "$(BEARER_DIR)" "$(BEARER_VERSION)"; \
		echo "Hoàn tất. Kiểm tra lại PATH ($(BEARER_DIR)) nếu chưa gọi được 'bearer'."; \
	fi

clean:
	rm -rf $(BIN_DIR)