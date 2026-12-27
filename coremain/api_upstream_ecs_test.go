package coremain

import (
	"encoding/json"
	"sync"
	"testing"

	"github.com/IrineSistiana/mosdns/v5/pkg/ecs"
)

func TestForwardECSPolicyIncludesLegacyInputs(t *testing.T) {
	m := NewTestMosdnsWithPlugins(nil)
	m.RegisterECSHandler("legacy", ecs.Args{Forward: true})
	if m.ForwardECSPolicy() != nil {
		t.Fatal("legacy-only ECS changed the forward cache namespace")
	}
	upstreams := []UpstreamOverrideConfig{{Enabled: true, ECS: &ecs.Args{Preset: "192.0.2.1"}}}
	m.RegisterForwardECS("resolver", upstreams)
	policy := m.ForwardECSPolicy()
	if policy == nil || !policy.Forward || policy.Send {
		t.Fatalf("legacy forwarding dependency lost: %#v", policy)
	}
	m.RegisterECSHandler("legacy-send", ecs.Args{Send: true})
	if updated := m.ForwardECSPolicy(); !updated.Send || updated.Digest == policy.Digest {
		t.Fatal("legacy send configuration did not change cache policy")
	}
	other := NewTestMosdnsWithPlugins(nil)
	other.RegisterForwardECS("resolver", upstreams)
	if other.ForwardECSPolicy().Digest == policy.Digest {
		t.Fatal("legacy handler configuration was omitted from the digest")
	}
}

func TestConcurrentECSRegistrationKeepsDependencies(t *testing.T) {
	m := NewTestMosdnsWithPlugins(nil)
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		m.RegisterForwardECS("resolver", []UpstreamOverrideConfig{{Enabled: true, ECS: &ecs.Args{Preset: "192.0.2.1"}}})
	}()
	go func() {
		defer wg.Done()
		m.RegisterECSForwarder()
	}()
	go func() {
		defer wg.Done()
		m.RegisterECSHandler("legacy", ecs.Args{Send: true})
	}()
	wg.Wait()
	if policy := m.ForwardECSPolicy(); policy == nil || !policy.Forward || !policy.Send {
		t.Fatalf("concurrent registration lost ECS inputs: %#v", policy)
	}
}

func TestUpstreamECSOverrideRoundTrip(t *testing.T) {
	defaults := []UpstreamOverrideConfig{{Tag: "dns", Enabled: true, ECS: &ecs.Args{Preset: "203.0.113.1", Mask4: 24}}}
	for _, tc := range []struct {
		raw      string
		expected string
	}{
		{`{"tag":"dns","enabled":true}`, "203.0.113.1"},
		{`{"tag":"dns","enabled":true,"ecs":null}`, ""},
		{`{"tag":"dns","enabled":true,"ecs":{"preset":"2001:db8::1","send":true,"mask6":56}}`, "2001:db8::1"},
	} {
		var config UpstreamOverrideConfig
		if err := json.Unmarshal([]byte(tc.raw), &config); err != nil {
			t.Fatal(err)
		}
		actual := inheritUpstreamECS([]UpstreamOverrideConfig{config}, defaults)[0]
		raw, err := json.Marshal(actual)
		if err != nil {
			t.Fatal(err)
		}
		var restored UpstreamOverrideConfig
		if err := json.Unmarshal(raw, &restored); err != nil {
			t.Fatal(err)
		}
		restored = inheritUpstreamECS([]UpstreamOverrideConfig{restored}, defaults)[0]
		var preset string
		if restored.ECS != nil {
			preset = restored.ECS.Preset
		}
		if preset != tc.expected || (tc.expected == "" && restored.ECS != nil) {
			t.Fatalf("%s => %s, expected %q", tc.raw, raw, tc.expected)
		}
	}
}

func TestUpstreamECSOmittedEditPreservesSavedOverride(t *testing.T) {
	for _, raw := range []string{
		`{"tag":"dns","ecs":{"preset":"198.51.100.1"}}`,
		`{"tag":"dns","ecs":null}`,
	} {
		var saved UpstreamOverrideConfig
		if err := json.Unmarshal([]byte(raw), &saved); err != nil {
			t.Fatal(err)
		}
		defaults := []UpstreamOverrideConfig{{Tag: "dns", ECS: &ecs.Args{Preset: "203.0.113.1"}}}
		entries := inheritUpstreamECS([]UpstreamOverrideConfig{{Tag: "dns"}}, []UpstreamOverrideConfig{saved})
		updated := inheritUpstreamECS(entries, defaults)[0]
		if updated.ECS != saved.ECS || !updated.ecsSpecified {
			t.Fatalf("saved ECS was lost: %s", raw)
		}
	}
}

func TestUpstreamECSInheritsUntaggedYAMLByUniqueAddress(t *testing.T) {
	old := []UpstreamOverrideConfig{{Tag: "ui-name", Addr: "192.0.2.53"}}
	defaults := []UpstreamOverrideConfig{{Addr: "192.0.2.53", ECS: &ecs.Args{Preset: "203.0.113.1"}}}
	if inherited := inheritUpstreamECS(old, defaults)[0]; inherited.ECS != defaults[0].ECS {
		t.Fatal("ECS was lost when the untagged upstream acquired a UI name")
	}
	defaults = append(defaults, UpstreamOverrideConfig{Addr: "192.0.2.53", ECS: &ecs.Args{Preset: "198.51.100.1"}})
	if inherited := inheritUpstreamECS(old, defaults)[0]; inherited.ECS != nil {
		t.Fatal("ambiguous address inherited an unrelated upstream's ECS")
	}
}
