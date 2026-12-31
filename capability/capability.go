// Package capability validates agent capability documents and panel
// requests against capability-negotiation.v1.json (protocol PR #2).
// Go port of validate_capability.py, same behavior. Stdlib only.
package capability

import "fmt"

var forbidden = map[string]bool{
	"secret": true, "token": true, "password": true, "private_key": true,
	"endpoint_ip": true, "peer_ip": true,
}

var arches = map[string]bool{"linux-amd64": true, "linux-arm64": true}

func scan(obj interface{}, errors *[]string) {
	switch v := obj.(type) {
	case map[string]interface{}:
		for key, value := range v {
			if forbidden[key] {
				*errors = append(*errors, fmt.Sprintf("forbidden field: %s", key))
			}
			scan(value, errors)
		}
	case []interface{}:
		for _, item := range v {
			scan(item, errors)
		}
	}
}

func asInt(v interface{}) (int, bool) {
	f, ok := v.(float64)
	if !ok || f != float64(int(f)) {
		return 0, false
	}
	return int(f), true
}

// ValidateCapability checks an agent capability document.
func ValidateCapability(doc map[string]interface{}) []string {
	var errors []string
	if doc == nil {
		return []string{"capability document must be a JSON object"}
	}
	scan(doc, &errors)
	if v, ok := asInt(doc["protocol_version"]); !ok || v != 1 {
		errors = append(errors, "REJECT protocol_version_unsupported")
	}
	if arch, _ := doc["arch"].(string); !arches[arch] {
		errors = append(errors, "REJECT arch_unsupported")
	}
	if label, _ := doc["agent_label"].(string); label == "" {
		errors = append(errors, "agent_label required")
	}
	seen := map[string]bool{}
	if cores, ok := doc["cores"].([]interface{}); ok {
		for _, raw := range cores {
			entry, _ := raw.(map[string]interface{})
			core, _ := entry["core"].(string)
			if seen[core] {
				errors = append(errors, fmt.Sprintf("duplicate core entry: %s", core))
			}
			seen[core] = true
			flags, _ := entry["flags"].(map[string]interface{})
			for _, flag := range []string{
				"needs_privilege", "privilege_available", "needs_port", "can_enable"} {
				if _, ok := flags[flag].(bool); !ok {
					errors = append(errors, fmt.Sprintf(
						"%s: flag %s must be boolean", core, flag))
				}
			}
			ids := map[int]bool{}
			methods, _ := entry["methods"].([]interface{})
			for _, rawMethod := range methods {
				method, _ := rawMethod.(map[string]interface{})
				id, _ := asInt(method["method_id"])
				ids[id] = true
			}
			if len(ids) != len(methods) || len(methods) == 0 {
				errors = append(errors, fmt.Sprintf(
					"%s: method ids must be unique and non-empty", core))
			}
		}
	}
	if len(seen) == 0 {
		errors = append(errors, "at least one core entry required")
	}
	return errors
}

// ValidateRequest checks a panel core/method request against the document.
func ValidateRequest(doc, request map[string]interface{}) []string {
	var errors []string
	var entry map[string]interface{}
	if cores, ok := doc["cores"].([]interface{}); ok {
		for _, raw := range cores {
			candidate, _ := raw.(map[string]interface{})
			if candidate["core"] == request["core"] {
				entry = candidate
			}
		}
	}
	if entry == nil {
		return []string{"REJECT core_unknown"}
	}
	flags, _ := entry["flags"].(map[string]interface{})
	if flags["can_enable"] != true {
		errors = append(errors, "REJECT can_enable_false")
	}
	if flags["needs_privilege"] == true && flags["privilege_available"] != true {
		errors = append(errors, "REJECT privilege_unavailable")
	}
	methods := map[int]string{}
	if list, ok := entry["methods"].([]interface{}); ok {
		for _, raw := range list {
			method, _ := raw.(map[string]interface{})
			id, _ := asInt(method["method_id"])
			name, _ := method["method"].(string)
			methods[id] = name
		}
	}
	id, _ := asInt(request["method_id"])
	if methods[id] != request["method"] {
		errors = append(errors, "REJECT method_unknown")
	}
	return errors
}
