package analyzer

// Severity represents the risk level of a security finding.
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
	SeverityInfo     Severity = "INFO"
)

// Finding represents a single static security issue detected in a Gno realm.
type Finding struct {
	RuleID      string   `json:"rule_id"`
	Title       string   `json:"title"`
	Severity    Severity `json:"severity"`
	File        string   `json:"file"`
	Line        int      `json:"line"`
	Snippet     string   `json:"snippet"`
	Description string   `json:"description"`
	Remediation string   `json:"remediation"`
}

// Summary aggregates finding counts by severity.
type Summary struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
	Total    int `json:"total"`
}

// Report is the complete deterministic audit output for a scanned target.
type Report struct {
	Target       string    `json:"target"`
	FilesScanned int       `json:"files_scanned"`
	SourceSHA256 string    `json:"source_sha256"`
	Score        int       `json:"score"`
	Grade        string    `json:"grade"`
	Findings     []Finding `json:"findings"`
	Summary      Summary   `json:"summary"`
}
