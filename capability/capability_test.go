package capability

import (
	"strings"
	"testing"
)

func doc() map[string]interface{} {
	return map[string]interface{}{
		"protocol_version": float64(1),
		"agent_label":      "tehran-1",
		"arch":             "linux-amd64",
		"cores": []interface{}{
			map[string]interface{}{
				"core": "ctunnel", "core_version": "2.0.0",
				"methods": []interface{}{map[string]interface{}{
					"method_id": float64(1), "method": "6to4"}},
				"flags": map[string]interface{}{
					"needs_privilege": true, "privilege_available": true,
					"needs_port": true, "can_enable": true},
			},
			map[string]interface{}{
				"core": "udp2raw", "core_version": "20230206.0",
				"methods": []interface{}{map[string]interface{}{
					"method_id": float64(1), "method": "faketcp"}},
				"flags": map[string]interface{}{
					"needs_privilege": true, "privilege_available": false,
					"needs_port": true, "can_enable": false},
			},
		},
	}
}

func contains(errors []string, needle string) bool {
	for _, e := range errors {
		if strings.Contains(e, needle) {
			return true
		}
	}
	return false
}

func TestValidDocument(t *testing.T) {
	if errors := ValidateCapability(doc()); len(errors) != 0 {
		t.Fatalf("expected valid, got %v", errors)
	}
}

func TestVersionRejected(t *testing.T) {
	d := doc()
	d["protocol_version"] = float64(99)
	if !contains(ValidateCapability(d), "protocol_version_unsupported") {
		t.Fatal("expected rejection")
	}
}

func TestCompatibleRequest(t *testing.T) {
	request := map[string]interface{}{
		"core": "ctunnel", "method_id": float64(1), "method": "6to4"}
	if errors := ValidateRequest(doc(), request); len(errors) != 0 {
		t.Fatalf("expected valid, got %v", errors)
	}
}

func TestCanEnableFalseRejected(t *testing.T) {
	request := map[string]interface{}{
		"core": "udp2raw", "method_id": float64(1), "method": "faketcp"}
	errors := ValidateRequest(doc(), request)
	if !contains(errors, "can_enable_false") ||
		!contains(errors, "privilege_unavailable") {
		t.Fatalf("expected rejections, got %v", errors)
	}
}

func TestUnknownMethodRejected(t *testing.T) {
	request := map[string]interface{}{
		"core": "ctunnel", "method_id": float64(2), "method": "nope"}
	if !contains(ValidateRequest(doc(), request), "method_unknown") {
		t.Fatal("expected rejection")
	}
}
