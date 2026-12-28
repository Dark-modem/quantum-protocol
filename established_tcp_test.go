package protocol

import (
	"encoding/json"
	"strings"
	"testing"
)

// Nil EstablishedTCP (source absent/errored) must stay visible as
// null and must not collapse into a measured zero.
func TestEstablishedTCPNilVsZero(t *testing.T) {
	raw, err := json.Marshal(ResourceReport{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"established_tcp":null`) {
		t.Fatalf("nil EstablishedTCP must marshal as null, got %s", raw)
	}

	zero := ResourceReport{EstablishedTCP: &EstablishedTCP{
		Side: "iran", SampledAt: 1700000000,
		Ports: []EstablishedTCPPort{{Port: 8443, Count: 0}},
	}}
	raw, err = json.Marshal(zero)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"established_tcp":null`) ||
		!strings.Contains(string(raw), `"count":0`) {
		t.Fatalf("measured zero must not marshal as null, got %s", raw)
	}
	var back ResourceReport
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if back.EstablishedTCP == nil || back.EstablishedTCP.Side != "iran" ||
		len(back.EstablishedTCP.Ports) != 1 || back.EstablishedTCP.Ports[0].Count != 0 {
		t.Fatalf("round trip lost the measured zero: %+v", back.EstablishedTCP)
	}
}

// JSON from before EstablishedTCP existed decodes with a nil field.
func TestEstablishedTCPOldJSONDecodes(t *testing.T) {
	old := `{"cpu_cores":4,"cpu_percent":12.5,"listening":[{"proto":"tcp","port":8443,"addr":"0.0.0.0"}]}`
	var r ResourceReport
	if err := json.Unmarshal([]byte(old), &r); err != nil {
		t.Fatal(err)
	}
	if r.EstablishedTCP != nil {
		t.Fatalf("old JSON must decode EstablishedTCP as nil, got %+v", r.EstablishedTCP)
	}
	if r.CPUCores != 4 || len(r.Listening) != 1 {
		t.Fatalf("old JSON fields lost: %+v", r)
	}
}
