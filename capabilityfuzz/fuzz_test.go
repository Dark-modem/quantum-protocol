package capabilityfuzz

import (
	"math/rand"
	"testing"
)

func validDocument() Document {
	return Document{ProtocolVersion: 1, AgentLabel: "agent-ir-1",
		Arch: "linux-amd64",
		Cores: []CoreEntry{{Core: "ctunnel", MethodIDs: []int{1, 2, 3},
			NeedsPrivilege: true, PrivilegeAvailable: true,
			NeedsPort: true, CanEnable: true}}}
}

func TestCompatibleRequest(t *testing.T) {
	if reason := ValidateRequest(validDocument(), Request{Core: "ctunnel", MethodID: 2}); reason != "" {
		t.Fatalf("reason = %s, want compatible", reason)
	}
}

// Property: any protocol version other than 1 is rejected typed.
func TestPropertyVersion(t *testing.T) {
	for version := -2; version <= 5; version++ {
		doc := validDocument()
		doc.ProtocolVersion = version
		reasons := ValidateDocument(doc)
		if version == 1 && len(reasons) != 0 {
			t.Fatalf("version 1 rejected: %v", reasons)
		}
		if version != 1 && (len(reasons) == 0 || reasons[0] != VersionUnsupported) {
			t.Fatalf("version %d reasons = %v", version, reasons)
		}
	}
}

// Property: unknown core/method and disabled cores always reject typed.
func TestPropertyRejections(t *testing.T) {
	doc := validDocument()
	if reason := ValidateRequest(doc, Request{Core: "frp", MethodID: 1}); reason != CoreUnknown {
		t.Fatalf("reason = %s, want %s", reason, CoreUnknown)
	}
	if reason := ValidateRequest(doc, Request{Core: "ctunnel", MethodID: 99}); reason != MethodUnknown {
		t.Fatalf("reason = %s, want %s", reason, MethodUnknown)
	}
	doc.Cores[0].CanEnable = false
	if reason := ValidateRequest(doc, Request{Core: "ctunnel", MethodID: 1}); reason != CanEnableFalse {
		t.Fatalf("reason = %s, want %s", reason, CanEnableFalse)
	}
	doc.Cores[0].CanEnable = true
	doc.Cores[0].PrivilegeAvailable = false
	if reason := ValidateRequest(doc, Request{Core: "ctunnel", MethodID: 1}); reason != PrivilegeUnavailable {
		t.Fatalf("reason = %s, want %s", reason, PrivilegeUnavailable)
	}
}

// Property: random method IDs are compatible exactly when announced.
func TestPropertyRandomMethodIDs(t *testing.T) {
	rng := rand.New(rand.NewSource(3))
	doc := validDocument()
	announced := map[int]bool{1: true, 2: true, 3: true}
	for i := 0; i < 2000; i++ {
		id := rng.Intn(60) - 5
		reason := ValidateRequest(doc, Request{Core: "ctunnel", MethodID: id})
		if announced[id] && reason != "" {
			t.Fatalf("id %d rejected: %s", id, reason)
		}
		if !announced[id] && reason != MethodUnknown {
			t.Fatalf("id %d reason = %s, want %s", id, reason, MethodUnknown)
		}
	}
}

func FuzzValidateRequest(f *testing.F) {
	f.Add(1, "linux-amd64", "ctunnel", 1)
	f.Add(2, "windows", "unknown", -1)
	f.Fuzz(func(t *testing.T, version int, arch, core string, methodID int) {
		doc := validDocument()
		doc.ProtocolVersion = version
		doc.Arch = arch
		reason := ValidateRequest(doc, Request{Core: core, MethodID: methodID})
		if version != 1 && reason != VersionUnsupported {
			t.Fatalf("version %d reason = %s", version, reason)
		}
		if reason == "" && (core != "ctunnel" || methodID < 1 || methodID > 3) {
			t.Fatalf("incompatible request accepted: %s/%d", core, methodID)
		}
	})
}
