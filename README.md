# vn-pdpl-cli (`pdpl`)

[![GitHub Release](https://img.shields.io/github/v/release/KuroNgo/vn-pdpl-cli)](https://github.com/KuroNgo/vn-pdpl-cli/releases)
[![Go Reference](https://pkg.go.dev/badge/github.com/KuroNgo/vn-pdpl-cli.svg)](https://pkg.go.dev/github.com/KuroNgo/vn-pdpl-cli)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

Công cụ CLI mã nguồn mở hỗ trợ rà soát tuân thủ **Luật Bảo vệ dữ liệu cá nhân số 91/2025/QH15** và **Nghị định 356/2025/NĐ-CP** (hiệu lực từ 01/01/2026) trên toàn ngăn xếp dự án — từ mã nguồn đa ngôn ngữ (**Go, JavaScript, TypeScript/Vue, Python, Java, PHP, Ruby, C#**), schema cơ sở dữ liệu (`.sql`, `.prisma`) cho tới cấu hình hạ tầng (`.env*`, Docker/YAML/Terraform/TOML). Công cụ kết hợp engine phân tích của **Bearer CLI (`v2.1.3`)** với bộ rule YAML đa ngôn ngữ nhúng sẵn, bộ quét cấu hình ngoài mã nguồn và bộ lọc ngữ cảnh thông minh **Zero-Config**.

## Overview (English)

**`vn-pdpl-cli` (`pdpl`)** is a standalone DevSecOps static compliance auditing CLI for **Vietnam's Personal Data Protection Law (Law No. 91/2025/QH15)** and **Decree 356/2025/NĐ-CP** (effective January 1, 2026). Powered by **Bearer CLI (`v2.1.3`)**, embedded multi-language YAML rules, a built-in non-code config/schema scanner, and context-aware false-positive suppression, it helps engineering teams:
- Classify **Basic Personal Data (Article 3)** vs. **Sensitive Personal Data (Article 4)** with exact source file and line-level locations across multi-language codebases (**Go, JS/TS/Vue, Python, Java, PHP, Ruby, C#**) and `.sql`/`.prisma` database schemas.
- Run **Zero-Config** scans out of the box—automatically skipping generated files (`*.pb.go`, `*swagger*`, `*Api.ts`, `wire_gen.go`), expanding naming variants (`snake_case`, `camelCase`, `PascalCase`, `UPPER_SNAKE_CASE`), and suppressing common false positives (invoice corporate bank accounts, UI/font settings, sanitized OpenTelemetry configs).
- Detect **Cross-Border Data Transfers (Article 17)** across both application code and `.env*` / infrastructure configs with automatic `***REDACTED***` secret masking in reports.
- Verify **Consent (Article 6)** (blocking pre-ticked opt-ins), **DSAR 20-Day Deletion SLAs (Article 5)**, and **Technical Security (Article 12)** controls.
- Automatically evaluate **Startup & Small Business Exemptions (Article 41)** and identify required filings with **Bộ Công an / Cục A05** (**Mẫu số 09**, **Mẫu số 10**, and **DPO** appointment).

## Ví dụ Output thực tế trên Terminal

```text
$ pdpl --target .

=== BÁO CÁO ĐỐI CHIẾU LUẬT BVDLCN 91/2025/QH15 & NĐ 356/2025/NĐ-CP ===
Lỗi cần xử lý (HIGH/MED) : 3
Dữ liệu cơ bản (Đ.3 LOW) : 12 luồng
Dữ liệu nhạy cảm (Đ.4)   : true
Xuyên biên giới (Đ.17)   : true
Trạng thái miễn Đ.41     : KHÔNG ĐƯỢC MIỄN ĐIỀU 41 (Có dấu hiệu trực tiếp xử lý dữ liệu cá nhân nhạy cảm (Điều 4))

--- Hồ sơ & nghĩa vụ cần lưu ý ---
  • Hồ sơ đánh giá tác động xử lý dữ liệu cá nhân - Mẫu số 10 (nộp Cục A05 trong 60 ngày)
  • Quyết định chỉ định nhân sự/bộ phận bảo vệ dữ liệu cá nhân - DPO (Điều 13)
  • Hồ sơ đánh giá tác động chuyển dữ liệu cá nhân ra nước ngoài - Mẫu số 09 (nộp Cục A05 trong 60 ngày)

--- Chi tiết các điểm cần xử lý ---
[1] [HIGH] [Điều 4] Sensitive Personal Data Column in DB Schema (pdpl_schema_sensitive_column)
    Vị trí : migrations/004_kyc_profiles.sql:12
    Code   : cccd_image TEXT NOT NULL,
    Gợi ý  : Cột dữ liệu nhạy cảm theo Điều 4 NĐ 356/2025/NĐ-CP: bắt buộc phân quyền RBAC chặt chẽ, mã hóa at-rest và làm mất quyền miễn trừ Điều 41.

[2] [MEDIUM] [Điều 10 & Điều 17] Third-Party AI / Analytics Service Key in Config (pdpl_env_third_party_ai_analytics)
    Vị trí : .env:18
    Code   : OPENAI_API_KEY=***REDACTED***
    Gợi ý  : Đảm bảo không gửi dữ liệu cá nhân chưa ẩn danh tới dịch vụ AI/Analytics nước ngoài và có cơ chế xin đồng ý rõ ràng (Điều 6, Điều 10).

[3] [MEDIUM] [Điều 5] 30-Day Retention/Purge Interval in DB Schema (Exceeds 20-Day DSAR SLA) (pdpl_schema_gdpr_30_day_retention)
    Vị trí : migrations/004_kyc_profiles.sql:15
    Code   : deleted_at TIMESTAMPTZ DEFAULT NOW() + INTERVAL '30 days'
    Gợi ý  : Điều chỉnh chu kỳ xóa/ẩn danh dữ liệu xuống tối đa 20 ngày để đáp ứng SLA xóa dữ liệu theo Điều 5 Nghị định 356/2025/NĐ-CP.

Kiểm kê Đ.3 (12 luồng): Country, Email Address, Fullname, IP address, Passwords, Telephone Number (thêm --inventory để xem chi tiết từng file)
```

## Phạm vi rà soát & Cơ chế thông minh (Zero-Config)

- **Chạy ngay không cần cấu hình (`Zero-Config`):** Nếu dự án chưa có `.pdpl.yml`, `pdpl` tự động áp dụng cấu hình mặc định cho nhóm `startup`, bỏ qua các tệp sinh tự động (`*.pb.go`, `*swagger*`, `*Api.ts`, `*.gen.go`, `wire_gen.go`, `mock_*.go`) và tách riêng bản đồ kiểm kê dữ liệu cơ bản Điều 3 (`LOW`) khỏi các lỗi cần xử lý (`MEDIUM`/`HIGH`/`CRITICAL`).
- **Bộ lọc ngữ cảnh thông minh (`SmartFilter`):** Tự động phân biệt tài khoản ngân hàng thụ hưởng của doanh nghiệp trên hóa đơn PDF/merchant với tài khoản ngân hàng cá nhân người dùng; bỏ qua nhiễu UI/font/theme và các endpoint OpenTelemetry đã cấu hình processor xóa IP/email.
- **Mã nguồn đa ngôn ngữ (qua Bearer CLI & rule PDPL nhúng sẵn):** Hỗ trợ **Go, JavaScript, TypeScript (bao gồm Vue 3 / Nuxt), Python, Java, PHP, Ruby và C#**, tự động mở rộng đồng thời 4 quy ước đặt tên (`snake_case`, `camelCase`, `PascalCase`, `UPPER_SNAKE_CASE`).
- **Cấu hình hạ tầng & biến môi trường:** Tự động quét `.env`, `.env.*`, `docker-compose*.yml`, `.yaml`, `.toml`, `.tf`, `.hcl`, `.ini`, `.conf` (kể cả các file `.env` nằm trong `.gitignore`) và che giá trị biến môi trường thành `***REDACTED***` trên báo cáo.
- **Schema cơ sở dữ liệu:** Quét trực tiếp các file migration `.sql` và `schema.prisma` để phát hiện cột dữ liệu cơ bản (Điều 3), cột dữ liệu nhạy cảm (Điều 4) và chu kỳ lưu trữ vượt quá 20 ngày (Điều 5).
- **Mở rộng cho mọi ngôn ngữ khác:** Hỗ trợ quét từ khóa nhạy cảm và biểu thức chính quy tùy chỉnh (`extra_sensitive_terms`, `custom_checks`) trên mọi tệp văn bản/mã nguồn dưới 2MB (như Rust, Kotlin, Swift, Dart, HTML/templates).

## Yêu cầu môi trường

- **Bearer CLI (`v2.1.3`)** có sẵn trong `PATH` (phiên bản đã kiểm thử tương thích định dạng báo cáo)
- **Go 1.22+** (chỉ cần nếu cài qua `go install` hoặc tự biên dịch từ mã nguồn)

## Cài đặt

### Cách 1: Cài đặt độc lập (Khuyên dùng)

1. Cài đặt **Bearer CLI `v2.1.3`** (Linux/macOS):
   ```bash
   mkdir -p "$HOME/.local/bin"
   curl -sfL [https://raw.githubusercontent.com/Bearer/bearer/main/contrib/install.sh](https://raw.githubusercontent.com/Bearer/bearer/main/contrib/install.sh) | sh -s -- -b "$HOME/.local/bin" v2.1.3
   export PATH="$PATH:$HOME/.local/bin"
   bearer version
   ```
2. Cài đặt `pdpl` qua Go hoặc tải trực tiếp file binary từ trang [Releases](https://github.com/KuroNgo/vn-pdpl-cli/releases):
   ```bash
   go install [github.com/KuroNgo/vn-pdpl-cli/cmd/pdpl@latest](https://github.com/KuroNgo/vn-pdpl-cli/cmd/pdpl@latest)
   ```
   *(Bộ rule mặc định `rules/pdpl` đã được nhúng trực tiếp bên trong binary `pdpl`, bạn chỉ cần duy nhất file thực thi này để chạy ở bất kỳ thư mục dự án nào.)*

### Cách 2: Biên dịch từ mã nguồn

```bash
git clone [https://github.com/KuroNgo/vn-pdpl-cli.git](https://github.com/KuroNgo/vn-pdpl-cli.git)
cd vn-pdpl-cli

make -f makefile install-bearer
export PATH="$PATH:$HOME/.local/bin"

make -f makefile build
```

## Cách sử dụng

### 1. Quét nhanh toàn bộ dự án (Không cần khởi tạo config)

```bash
cd /path/to/your-project
pdpl --target .
```
*(Tự động nạp `.pdpl.yml` nếu có hoặc dùng mặc định `startup`, bỏ qua file sinh tự động, chạy bộ rule PDPL nhúng sẵn kèm bộ quét `.env*`/`.sql`/`.prisma` và tự động che giá trị biến môi trường thành `***REDACTED***`.)*

### 2. Xem chi tiết từng luồng dữ liệu cơ bản (Điều 3) hoặc quét cả file generated

```bash
pdpl --target . --inventory
pdpl --target . --include-generated
```

### 3. Quét phần thay đổi trên PR (`--diff`) và chặn lỗi `HIGH`

```bash
pdpl --target . --diff --fail-on-high
```

### 4. Xuất báo cáo JSON để tích hợp tool/script khác

```bash
pdpl --target . --format json > pdpl-report.json
```

## Tùy biến theo dự án & Xử lý cảnh báo giả

### 1. Cấu hình toàn dự án (`.pdpl.yml`)

Chạy `pdpl init` (hoặc sao chép `.pdpl.example.yml` thành `.pdpl.yml`) tại thư mục gốc dự án khi cần tùy biến:
- Khai báo `entity_size` (`micro`, `small`, `startup`, `medium`, `large`, `enterprise`), `is_data_processor_b2b` và `estimated_subjects` để tự động đối chiếu điều kiện miễn/hoãn thủ tục theo **Điều 41**.
- Tắt các rule không áp dụng trên toàn bộ dự án qua `disabled_rules` hoặc đổi mức độ cảnh báo qua `severity_overrides`.
- Bổ sung từ khóa nhạy cảm đặc thù qua `extra_sensitive_terms` (tự động mở rộng cả `snake_case`, `camelCase`, `PascalCase`, `UPPER_SNAKE_CASE`) hoặc thêm rule regex mới qua `custom_checks`.

### 2. Bỏ qua cảnh báo giả theo từng dòng (`pdpl-ignore`)

Gắn chỉ thị `pdpl-ignore` ngay tại dòng cấu hình, mã nguồn hoặc cột SQL đã thẩm định ngoại lệ (hỗ trợ cả comment cuối dòng lẫn dòng comment liền kề phía trên):

```env
R2_PUBLIC_ASSETS=[https://cdn.r2.cloudflarestorage.com](https://cdn.r2.cloudflarestorage.com) # pdpl-ignore: pdpl_env_cross_border_endpoint
```

```sql
CREATE TABLE merchants (
  -- pdpl-ignore: pdpl_schema_sensitive_column
  merchant_settlement_bank_account VARCHAR(64),
  user_cccd_image TEXT NOT NULL
);
```

## Tích hợp AI Coding Assistant (`SKILL.md`)

Repo cung cấp sẵn tệp hướng dẫn chuẩn [`SKILL.md`](SKILL.md) mô tả quy trình rà soát, phân loại Điều 3/Điều 4/Điều 41 và xử lý từng bước bằng `pdpl`. Bạn có thể sao chép tệp này vào thư mục skill của trợ lý AI trong dự án (ví dụ `.claude/skills/pdpl-audit/SKILL.md` hoặc `.cursor/skills/pdpl-audit/SKILL.md`) để LLM tự động đọc báo cáo và đề xuất phương án khắc phục chính xác.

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

      - name: Run VN PDPL Compliance Scan
        uses: KuroNgo/vn-pdpl-cli@v0.3.0
```

### Các tham số tùy chọn của Action

| Input | Mặc định | Mô tả |
| :--- | :--- | :--- |
| `target` | `.` | Thư mục mã nguồn cần quét |
| `diff` | `true` | Chỉ quét các file thay đổi trên Pull Request |
| `fail-on-high` | `true` | Chặn CI (exit code 1) khi phát hiện cảnh báo `HIGH` hoặc `CRITICAL` |
| `bearer-version` | `v2.1.3` | Phiên bản Bearer CLI được cài đặt trong runner |

### Lưu ý khi chạy trên CI/CD

- Đặt `fetch-depth: 0` ở bước checkout repo chính để `--diff` có đủ lịch sử Git so sánh với nhánh đích.
- Các giá trị biến môi trường trong `.env*` được tự động ẩn dưới dạng `***REDACTED***` khi xuất báo cáo, tuy nhiên vẫn không nên đưa dữ liệu người dùng thật vào file cấu hình quét hoặc log CI.

## Giấy phép & Miễn trừ trách nhiệm

- Dự án được phát hành theo giấy phép **Apache License 2.0** (xem chi tiết tại `LICENSE` và `NOTICE`).
- Công cụ này chỉ hỗ trợ rà soát kỹ thuật tự động trên mã nguồn và cấu hình hạ tầng; kết quả báo cáo không cấu thành tư vấn pháp lý chính thức và không thay thế việc thẩm định hồ sơ tuân thủ theo **Luật Bảo vệ dữ liệu cá nhân 91/2025/QH15** và **Nghị định 356/2025/NĐ-CP**.