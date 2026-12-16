// pdpl-ignore-file: pdpl_custom_sensitive_terms
package config

// DefaultConfig trả về cấu hình mặc định "Zero-Config" khi dự án chưa chạy pdpl init.
func DefaultConfig(projectName string) *ProjectConfig {
	return &ProjectConfig{
		ProjectName:         projectName,
		EntitySize:          "startup",
		IsDataProcessorB2B:  false,
		EstimatedSubjects:   1000,
		DisabledRules:       []string{},
		SeverityOverrides:   make(map[string]string),
		ExtraSensitiveTerms: []string{},
		CustomChecks:        []CustomPattern{},
	}
}

// BuiltinSensitiveTerms chứa các trường dữ liệu nhạy cảm đặc thù tại Việt Nam (Điều 4 NĐ 356/2025/NĐ-CP).
// Không đưa số CCCD thuần túy hoặc mã số thuế doanh nghiệp (Điều 3) vào danh sách này.
var BuiltinSensitiveTerms = []string{
	"cccd_image",
	"anh_cccd",
	"cmnd_image",
	"anh_cmnd",
	"id_card_front",
	"id_card_back",
	"so_bhxh",
	"bhxh_number",
	"social_insurance_number",
	"user_bank_account",
	"customer_bank_account",
	"personal_bank_account",
	"tai_khoan_ngan_hang_ca_nhan",
	"biometric_data",
	"fingerprint_data",
	"face_embedding",
	"du_lieu_sinh_trac",
	"gps_coordinates",
	"exact_location",
	"toa_do_gps",
	"medical_record",
	"health_status",
	"benh_an",
	"tinh_trang_suc_khoe",
}
