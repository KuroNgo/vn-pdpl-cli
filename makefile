BINARY_NAME ?= pdpl
BIN_DIR ?= bin
BINARY_PATH := $(BIN_DIR)/$(BINARY_NAME)
RULES_DIR ?=
CONFIG_FILE ?=
TARGET ?= .
SKIP_PATH ?=
INVENTORY ?=
INCLUDE_GENERATED ?=
BEARER_VERSION ?= v2.1.3
BEARER_DIR ?= $(HOME)/.local/bin

SCAN_FLAGS = --target "$(TARGET)" \
	$(if $(SKIP_PATH),--skip-path "$(SKIP_PATH)") \
	$(if $(RULES_DIR),--rules "$(RULES_DIR)") \
	$(if $(CONFIG_FILE),--config "$(CONFIG_FILE)") \
	$(if $(filter true 1,$(INVENTORY)),--inventory) \
	$(if $(filter true 1,$(INCLUDE_GENERATED)),--include-generated)

.DEFAULT_GOAL := help
.PHONY: help deps build test scan scan-ci scan-diff scan-json install-bearer release clean

help:
	@echo "Các lệnh khả dụng:"
	@echo "  make deps               - Đồng bộ go.mod và go.sum"
	@echo "  make build              - Build binary $(BINARY_PATH)"
	@echo "  make test               - Chạy unit test & regression test Go"
	@echo "  make scan               - Quét toàn bộ TARGET (mặc định Zero-Config)"
	@echo "  make scan-ci            - Quét toàn bộ TARGET và chặn lỗi HIGH/CRITICAL"
	@echo "  make scan-diff          - Quét phần thay đổi trên branch/PR (cần có binary bearer)"
	@echo "  make scan-json          - Xuất báo cáo dạng JSON ra stdout"
	@echo "  make install-bearer     - Cài đặt Bearer CLI $(BEARER_VERSION) vào $(BEARER_DIR)"
	@echo "  make release v=vX.Y.Z   - Chạy test, tạo tag SemVer và đẩy lên GitHub"
	@echo "  make clean              - Xóa thư mục build $(BIN_DIR)"

deps:
	go mod tidy

build:
	mkdir -p $(BIN_DIR)
	go build -o $(BINARY_PATH) ./cmd/pdpl

test:
	go test -race -v ./...

scan: build
	./$(BINARY_PATH) $(SCAN_FLAGS)

scan-ci: build
	./$(BINARY_PATH) $(SCAN_FLAGS) --fail-on-high

scan-diff: build
	./$(BINARY_PATH) $(SCAN_FLAGS) --diff --fail-on-high

scan-json: build
	./$(BINARY_PATH) $(SCAN_FLAGS) --format json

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

release: test
	@if ! echo "$(v)" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$$'; then \
		echo "Lỗi: Tag '$(v)' không đúng chuẩn SemVer (ví dụ: make release v=v0.3.0)"; \
		exit 1; \
	fi
	@if [ -n "$$(git status --porcelain)" ]; then \
		echo "Lỗi: Working tree còn thay đổi chưa commit. Hãy commit trước khi chạy release."; \
		exit 1; \
	fi
	git tag -a "$(v)" -m "Release $(v)"
	git push origin main "$(v)"

clean:
	rm -rf $(BIN_DIR)