// Package capabilityfuzz holds property checks for capability
// negotiation (quantum-protocol PR #2): supported protocol version,
// arch allowlist, typed rejection reasons, never a silent downgrade,
// no secrets or raw IPs. Stdlib only; no server test.
package capabilityfuzz

import "strings"

// Document is an agent capability announcement.
type Document struct {
	ProtocolVersion int
	AgentLabel      string
	Arch            string
	Cores           []CoreEntry
}

// CoreEntry is one announced core.
type CoreEntry struct {
	Core               string
	MethodIDs          []int
	NeedsPrivilege     bool
	PrivilegeAvailable bool
	NeedsPort          bool
	CanEnable          bool
}

// Request is a panel request against an announcement.
type Request struct {
	Core     string
	MethodID int
}

// Rejection reasons from the contract.
const (
	VersionUnsupported   = "protocol_version_unsupported"
	CoreUnknown          = "core_unknown"
	MethodUnknown        = "method_unknown"
	ArchUnsupported      = "arch_unsupported"
	PrivilegeUnavailable = "privilege_unavailable"
	CanEnableFalse       = "can_enable_false"
)

// ValidateDocument returns typed rejection reasons for a document.
func ValidateDocument(doc Document) []string {
	var reasons []string
	if doc.ProtocolVersion != 1 {
		reasons = append(reasons, VersionUnsupported)
	}
	if doc.Arch != "linux-amd64" && doc.Arch != "linux-arm64" {
		reasons = append(reasons, ArchUnsupported)
	}
	if doc.AgentLabel == "" || strings.Contains(doc.AgentLabel, "://") {
		reasons = append(reasons, CoreUnknown)
	}
	seen := map[string]bool{}
	for _, core := range doc.Cores {
		if seen[core.Core] {
			reasons = append(reasons, CoreUnknown)
		}
		seen[core.Core] = true
		if len(core.MethodIDs) == 0 {
			reasons = append(reasons, MethodUnknown)
		}
		ids := map[int]bool{}
		for _, id := range core.MethodIDs {
			if id < 1 || ids[id] {
				reasons = append(reasons, MethodUnknown)
			}
			ids[id] = true
		}
	}
	return reasons
}

// ValidateRequest returns "" when compatible, else a typed reason.
// Incompatible requests are rejected, never silently downgraded.
func ValidateRequest(doc Document, request Request) string {
	if reasons := ValidateDocument(doc); len(reasons) != 0 {
		return reasons[0]
	}
	for _, core := range doc.Cores {
		if core.Core != request.Core {
			continue
		}
		if !core.CanEnable {
			return CanEnableFalse
		}
		if core.NeedsPrivilege && !core.PrivilegeAvailable {
			return PrivilegeUnavailable
		}
		for _, id := range core.MethodIDs {
			if id == request.MethodID {
				return ""
			}
		}
		return MethodUnknown
	}
	return CoreUnknown
}
