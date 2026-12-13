BINARY_NAME ?= pdpi
BIN_DIR ?= bin
BINARY_PATH := $(BIN_DIR)/$(BINARY_NAME)
RULES_DIR ?= ./rules/pdpl
CONFIG_FILE ?= .pdpl.yml
TARGET ?= .

.PHONY: help deps build test scan scan-diff scan-json install-bearer clean

help:
	@echo "Các lệnh khả dụng:"
	@echo "  make deps            - Đồng bộ go.mod và go.sum"
	@echo "  make build           - Build binary $(BINARY_PATH)"
	@echo "  make test            - Chạy unit test Go"
	@echo "  make scan            - Quét toàn bộ TARGET với rules và config (TARGET=. CONFIG_FILE=.pdpl.yml)"
	@echo "  make scan-diff       - Quét phần thay đổi trên branch/PR (cần có binary bearer)"
	@echo "  make scan-json       - Xuất báo cáo dạng JSON ra stdout"
	@echo "  make install-bearer  - Cài đặt Bearer CLI vào ~/.local/bin"
	@echo "  make clean           - Xóa thư mục build $(BIN_DIR)"

deps:
	go mod tidy

build:
	mkdir -p $(BIN_DIR)
	go build -o $(BINARY_PATH) ./cmd/pdpi

test:
	go test -v ./...

scan: build
	./$(BINARY_PATH) --target "$(TARGET)" --rules "$(RULES_DIR)" --config "$(CONFIG_FILE)"

scan-diff: build
	./$(BINARY_PATH) --target "$(TARGET)" --rules "$(RULES_DIR)" --config "$(CONFIG_FILE)" --diff --fail-on-high

scan-json: build
	./$(BINARY_PATH) --target "$(TARGET)" --rules "$(RULES_DIR)" --config "$(CONFIG_FILE)" --format json

install-bearer:
	@if command -v bearer >/dev/null 2>&1; then \
		echo "Đã cài sẵn bearer: $$(bearer version)"; \
	else \
		mkdir -p "$$HOME/.local/bin"; \
		curl -sfL https://raw.githubusercontent.com/Bearer/bearer/main/contrib/install.sh | sh -s -- -b "$$HOME/.local/bin"; \
		echo "Hoàn tất. Kiểm tra lại PATH (~/.local/bin) nếu chưa gọi được 'bearer'."; \
	fi

clean:
	rm -rf $(BIN_DIR)