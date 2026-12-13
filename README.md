# pdpi-cli

Công cụ CLI mã nguồn mở hỗ trợ rà soát mã nguồn, schema và cấu hình hạ tầng theo **Luật Bảo vệ dữ liệu cá nhân số 91/2025/QH15** và **Nghị định 356/2025/NĐ-CP** (hiệu lực từ 01/01/2026), kết hợp engine phân tích của **Bearer CLI** với bộ rule và cấu hình tùy chỉnh theo từng dự án.

## Yêu cầu môi trường
- **Go 1.24+**
- **Bearer CLI (`bearer`)** có sẵn trong `PATH` (dùng cho bước phân tích mã/luồng dữ liệu)

## Cài đặt nhanh

1. **Cài đặt `bearer` CLI (trên Linux):**
   ```bash
   make install-bearer
   export PATH="$PATH:/usr/local/bin:$HOME/.local/bin"
   bearer version
   ```

2. **Build `pdpi`:**
   ```bash
   make build
   ```

## Cách sử dụng

### Quét toàn bộ một dự án bất kỳ
```bash
./bin/pdpi \
  --target /path/to/your-project \
  --rules ./rules/pdpl \
  --config /path/to/your-project/.pdpl.yml
```

### Quét chỉ phần thay đổi (chế độ `--diff`) và chặn khi có lỗi nặng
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

jobs:
  pdpl-scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read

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
          curl -sfL [https://raw.githubusercontent.com/Bearer/bearer/main/contrib/install.sh](https://raw.githubusercontent.com/Bearer/bearer/main/contrib/install.sh) | sh
          echo "$HOME/.local/bin" >> $GITHUB_PATH

      - name: Checkout and build pdpi-cli
        uses: actions/checkout@v4
        with:
          repository: KuroNgo/pdpi-cli
          path: .pdpi-cli

      - name: Run PDPL scan on diff
        run: |
          cd .pdpi-cli && go build -o bin/pdpi ./cmd/pdpi
          ./.pdpi-cli/bin/pdpi \
            --target . \
            --rules ./.pdpi-cli/rules/pdpl \
            --config ./.pdpl.yml \
            --diff \
            --fail-on-high
```

### Lưu ý khi chạy trên CI/CD
- Đặt `fetch-depth: 0` ở bước checkout repo chính để `--diff` có đủ lịch sử Git so sánh với nhánh đích.
- Không đưa secret, token hay dữ liệu người dùng thật vào file cấu hình quét hoặc log CI.