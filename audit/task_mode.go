package audit

const (
	ModeFullAudit   = "full_audit"
	ModeCodeAudit   = "code_audit"
	ModeThreatModel = "threat_modeling"
	ModeLegacy      = "legacy_audit"
)

func ValidTaskMode(mode string) bool {
	return mode == ModeFullAudit || mode == ModeCodeAudit || mode == ModeThreatModel || mode == ModeLegacy || mode == ""
}
