# pdpi-cli (`vn-pdpl-cli`)

[![GitHub Release](https://img.shields.io/github/v/release/KuroNgo/vn-pdpl-cli)](https://github.com/KuroNgo/vn-pdpl-cli/releases)
[![Go Reference](https://pkg.go.dev/badge/github.com/KuroNgo/vn-pdpl-cli.svg)](https://pkg.go.dev/github.com/KuroNgo/vn-pdpl-cli)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

Công cụ CLI mã nguồn mở hỗ trợ rà soát mã nguồn, schema và cấu hình hạ tầng theo **Luật Bảo vệ dữ liệu cá nhân số 91/2025/QH15** và **Nghị định 356/2025/NĐ-CP** (hiệu lực từ 01/01/2026), kết hợp engine phân tích của **Bearer CLI** với bộ rule YAML và cấu hình tùy chỉnh theo từng dự án.

## Overview (English)

**`vn-pdpl-cli` (`pdpi`)** is an open-source DevSecOps static compliance auditing CLI for **Vietnam's Personal Data Protection Law (Law No. 91/2025/QH15)** and **Decree 356/2025/NĐ-CP** (effective January 1, 2026). Powered by **Bearer CLI** and custom YAML rules, it helps engineering teams:
- Classify **Basic Personal Data (Article 3)** vs. **Sensitive Personal Data (Article 4)** across source code and database schemas.
- Detect **Cross-Border Data Transfers (Article 17)** (foreign cloud storage, external SaaS/APIs) and verify **Consent (Article 6)**, **DSAR SLAs (Article 5)**, and **Technical Security (Article 12)** controls.
- Automatically evaluate **Startup & Small Business Exemptions (Article 41)** and identify required filings with **Bộ Công an / Cục A05** (**Mẫu số 09**, **Mẫu số 10**, and **DPO** appointment).

## Yêu cầu môi trường
- **Bearer CLI (`bearer`)** có sẵn trong `PATH` (dùng cho bước phân tích mã nguồn và luồng dữ liệu)
- **Go 1.26+** (nếu cài qua `go install` hoặc tự biên dịch từ mã nguồn)

## Cài đặt

### Cách 1: Tải bản dựng sẵn từ GitHub Releases (Khuyên dùng)
1. Cài đặt **Bearer CLI** (Linux/macOS):
   ```bash
   mkdir -p "$HOME/.local/bin"
   curl -sfL [https://raw.githubusercontent.com/Bearer/bearer/main/contrib/install.sh](https://raw.githubusercontent.com/Bearer/bearer/main/contrib/install.sh) | sh -s -- -b "$HOME/.local/bin"
   export PATH="$PATH:$HOME/.local/bin"
   bearer version
   ```
2. Tải gói `pdpi` tương ứng với hệ điều hành tại trang [Releases](https://github.com/KuroNgo/vn-pdpl-cli/releases), giải nén để lấy binary `pdpi` cùng thư mục `rules/pdpl`.

### Cách 2: Cài qua `go install` hoặc biên dịch từ mã nguồn
```bash
# Cài trực tiếp binary qua Go toolchain
go install [github.com/KuroNgo/vn-pdpl-cli/cmd/pdpi@latest](https://github.com/KuroNgo/vn-pdpl-cli/cmd/pdpi@latest)

# Hoặc clone repo để lấy kèm bộ rules/pdpl và tự build
git clone [https://github.com/KuroNgo/vn-pdpl-cli.git](https://github.com/KuroNgo/vn-pdpl-cli.git)
cd vn-pdpl-cli

make -f makefile install-bearer
export PATH="$PATH:/usr/local/bin:$HOME/.local/bin"

make -f makefile build
```

## Cách sử dụng

### Quét toàn bộ một dự án bất kỳ
```bash
./bin/pdpi \
  --target /path/to/your-project \
  --rules ./rules/pdpl \
  --config /path/to/your-project/.pdpl.yml
```

### Quét chỉ phần thay đổi (`--diff`) và chặn khi có cảnh báo `HIGH`
```bash
./bin/pdpi \
  --target . \
  --rules ./rules/pdpl \
  --config .pdpl.yml \
  --diff \
  --fail-on-high
```

### Xuất báo cáo JSON để tích hợp tool/script khác
```bash
./bin/pdpi \
  --target . \
  --rules ./rules/pdpl \
  --config .pdpl.yml \
  --format json > pdpl-report.json
```

## Tùy biến theo dự án (`.pdpl.yml`)

Sao chép `.pdpl.example.yml` thành `.pdpl.yml` tại thư mục gốc dự án cần quét:
- Khai báo `entity_size` (`micro`, `startup`, `small`, `standard`), `is_data_processor_b2b` và `estimated_subjects` để tự động đối chiếu điều kiện miễn/hoãn thủ tục theo **Điều 41**.
- Tắt các rule không áp dụng qua `disabled_rules` hoặc đổi mức độ cảnh báo qua `severity_overrides`.
- Bổ sung từ khóa nhạy cảm đặc thù qua `extra_sensitive_terms` hoặc thêm rule regex mới qua `custom_checks`.

## Gắn vào CI/CD (GitHub Actions)

Thêm workflow dưới đây vào repo dự án của bạn (ví dụ `.github/workflows/pdpl-check.yml`) để tự động kiểm tra khi mở hoặc cập nhật Pull Request:

```yaml
name: VN PDPL Compliance Check

on:
   pull_request:
      branches: [ main, develop ]

permissions:
   contents: read

jobs:
   pdpl-scan:
      runs-on: ubuntu-latest
      steps:
         - name: Checkout target repository
           uses: actions/checkout@v4
           with:
              fetch-depth: 0

         - name: Set up Go
           uses: actions/setup-go@v5
           with:
              go-version: '1.26'

         - name: Install Bearer CLI
           run: |
              mkdir -p "$HOME/.local/bin"
              curl -sfL [https://raw.githubusercontent.com/Bearer/bearer/main/contrib/install.sh](https://raw.githubusercontent.com/Bearer/bearer/main/contrib/install.sh) | sh -s -- -b "$HOME/.local/bin"
              echo "$HOME/.local/bin" >> $GITHUB_PATH

         - name: Build and run PDPL scan on diff
           run: |
              git clone --depth 1 [https://github.com/KuroNgo/vn-pdpl-cli.git](https://github.com/KuroNgo/vn-pdpl-cli.git) /tmp/vn-pdpl-cli
              (cd /tmp/vn-pdpl-cli && go build -o /usr/local/bin/pdpi ./cmd/pdpi)
              CONFIG_ARG=""
              if [ -f ".pdpl.yml" ]; then
                CONFIG_ARG="--config .pdpl.yml"
              fi
              pdpi \
                --target . \
                --rules /tmp/vn-pdpl-cli/rules/pdpl \
                $CONFIG_ARG \
                --diff \
                --fail-on-high
```

### Lưu ý khi chạy trên CI/CD
- Đặt `fetch-depth: 0` ở bước checkout repo chính để `--diff` có đủ lịch sử Git so sánh với nhánh đích.
- Không đưa secret, token hay dữ liệu người dùng thật vào file cấu hình quét hoặc log CI.

## Giấy phép & Miễn trừ trách nhiệm
- Dự án được phát hành theo giấy phép **Apache License 2.0** (xem chi tiết tại `LICENSE` và `NOTICE`).
- Công cụ này chỉ hỗ trợ rà soát kỹ thuật tự động trên mã nguồn và cấu hình hạ tầng; kết quả báo cáo không cấu thành tư vấn pháp lý chính thức và không thay thế việc thẩm định hồ sơ tuân thủ theo **Luật Bảo vệ dữ liệu cá nhân 91/2025/QH15** và **Nghị định 356/2025/NĐ-CP**.