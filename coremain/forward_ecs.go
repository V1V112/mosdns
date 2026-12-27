package coremain

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"maps"
	"net/netip"

	"github.com/IrineSistiana/mosdns/v5/pkg/ecs"
	"github.com/miekg/dns"
)

// ForwardECSPolicy describes which request inputs can affect ECS.
// The digest namespaces cache entries across effective ECS configuration changes.
type ForwardECSPolicy struct {
	Digest       [16]byte
	Forward      bool
	Send         bool
	enabled      bool
	conservative bool
	presets      map[string]struct{}
	send4        [33]bool
	send6        [129]bool
}

// RegisterForwardECS is called during plugin initialization with the effective
// configuration, including overrides. Readers only see immutable snapshots.
func (m *Mosdns) RegisterForwardECS(tag string, upstreams []UpstreamOverrideConfig) {
	var forward, send, enabled bool
	var localArgs []ecs.Args
	for _, u := range upstreams {
		if u.ECS != nil && u.Enabled {
			enabled = true
			forward = forward || u.ECS.Forward
			send = send || (u.ECS.Send && u.ECS.Preset == "")
			localArgs = append(localArgs, *u.ECS)
		}
	}
	if !enabled {
		return
	}
	data, _ := json.Marshal(struct {
		Tag       string
		Upstreams []UpstreamOverrideConfig
	}{tag, upstreams})
	m.registerECSInputs("forward", data, forward, send, true, localArgs)
}

// DirectForwardECSPolicy describes one unconditionally selected forwarder.
// It can omit unrelated global ECS inputs since there is no client-based
// upstream selection outside this forwarder.
func DirectForwardECSPolicy(tag string, upstreams []UpstreamOverrideConfig) *ForwardECSPolicy {
	p := new(ForwardECSPolicy)
	for _, u := range upstreams {
		if u.Enabled && u.ECS != nil {
			p.enabled = true
			p.Forward = p.Forward || u.ECS.Forward
			p.Send = p.Send || (u.ECS.Send && u.ECS.Preset == "")
			p.registerLocalPrefix(*u.ECS)
		}
	}
	h := sha256.New()
	h.Write([]byte("direct-forward-ecs-v1\x00"))
	data, _ := json.Marshal(struct {
		Tag       string
		Upstreams []UpstreamOverrideConfig
	}{tag, upstreams})
	h.Write(data)
	copy(p.Digest[:], h.Sum(nil))
	return p
}

func (p *ForwardECSPolicy) HasECS() bool            { return p != nil && p.enabled }
func (p *ForwardECSPolicy) UsesClientECS() bool     { return p != nil && (p.Forward || p.conservative) }
func (p *ForwardECSPolicy) UsesClientAddress() bool { return p != nil && (p.Send || p.conservative) }

// RegisterECSHandler also accounts for ECS installed by a standalone handler
// before a forward. Legacy-only caches opt into its namespace with enable_ecs.
func (m *Mosdns) RegisterECSHandler(tag string, args ecs.Args) {
	if !args.Forward && !args.Send && args.Preset == "" {
		return
	}
	data, _ := json.Marshal(struct {
		Tag  string
		Args ecs.Args
	}{tag, args})
	m.registerECSInputs("ecs_handler", data, args.Forward, args.Send && args.Preset == "", false, []ecs.Args{args})
}

// RegisterECSForwarder accounts for forward_edns0opt when it forwards ECS.
func (m *Mosdns) RegisterECSForwarder() {
	m.registerECSInputs("forward_edns0opt", nil, true, false, false, nil)
}

func (m *Mosdns) registerECSInputs(kind string, data []byte, forward, send, enabled bool, localArgs []ecs.Args) {
	for {
		old := m.forwardECS.Load()
		policy := &ForwardECSPolicy{Forward: forward, Send: send, enabled: enabled, conservative: true}
		h := sha256.New()
		// Version the namespace when the meaning of an ECS cache key changes.
		h.Write([]byte("forward-ecs-v3\x00"))
		if old != nil {
			h.Write(old.Digest[:])
			policy.Forward = policy.Forward || old.Forward
			policy.Send = policy.Send || old.Send
			policy.enabled = policy.enabled || old.enabled
			policy.presets = maps.Clone(old.presets)
			policy.send4, policy.send6 = old.send4, old.send6
		}
		for _, args := range localArgs {
			policy.registerLocalPrefix(args)
		}
		h.Write([]byte(kind))
		h.Write([]byte{0})
		h.Write(data)
		copy(policy.Digest[:], h.Sum(nil))
		if m.forwardECS.CompareAndSwap(old, policy) {
			return
		}
	}
}

func (p *ForwardECSPolicy) registerLocalPrefix(args ecs.Args) {
	h, err := ecs.NewHandler(args)
	if err != nil {
		return // configuration-driven initialization separately rejects invalid ECS
	}
	if args.Preset != "" {
		option, _ := h.Select(nil, nil, dns.ClassINET, netip.Addr{})
		if subnet, ok := option.(*dns.EDNS0_SUBNET); ok {
			if prefix, valid := ecs.Canonical(subnet, true); valid {
				if p.presets == nil {
					p.presets = make(map[string]struct{})
				}
				p.presets[string(prefix)] = struct{}{}
			}
		}
	} else if args.Send {
		v4, _ := h.Select(nil, nil, dns.ClassINET, netip.IPv4Unspecified())
		v6, _ := h.Select(nil, nil, dns.ClassINET, netip.IPv6Unspecified())
		p.send4[v4.(*dns.EDNS0_SUBNET).SourceNetmask] = true
		p.send6[v6.(*dns.EDNS0_SUBNET).SourceNetmask] = true
	}
}

// AllowsLocalECS checks that a canonical, non-forwarded prefix is a configured
// preset or the original cache-key client's address at a configured send mask.
// This also validates dumps where the sent prefix and echoed response agree
// with each other but belong to an entirely different client.
func (p *ForwardECSPolicy) AllowsLocalECS(prefix []byte, addr netip.Addr) bool {
	if _, ok := p.presets[string(prefix)]; ok {
		return true
	}
	if len(prefix) < 3 {
		return false
	}
	mask := int(prefix[2])
	length := (mask + 7) / 8
	if len(prefix) != 3+length {
		return false
	}
	addr = addr.Unmap().WithZone("")
	if prefix[0] != 0 {
		return false
	}
	switch prefix[1] {
	case 1:
		if !addr.Is4() || mask > 32 || !p.send4[mask] {
			return false
		}
		ip := netip.PrefixFrom(addr, mask).Masked().Addr().As4()
		return bytes.Equal(prefix[3:], ip[:length])
	case 2:
		if !addr.Is6() || mask > 128 || !p.send6[mask] {
			return false
		}
		ip := netip.PrefixFrom(addr, mask).Masked().Addr().As16()
		return bytes.Equal(prefix[3:], ip[:length])
	}
	return false
}

func (m *Mosdns) ForwardECSPolicy() *ForwardECSPolicy {
	return m.CacheECSPolicy(false)
}

// CacheECSPolicy also exposes standalone ECS settings when a caller needs
// to account for legacy handlers. ForwardECSPolicy retains its original
// meaning for callers interested only in independent upstream ECS.
func (m *Mosdns) CacheECSPolicy(enableECS bool) *ForwardECSPolicy {
	policy := m.forwardECS.Load()
	if policy != nil && (policy.enabled || enableECS) {
		return policy
	}
	return nil
}

// RegisterECSCache records that a configured cache isolates client ECS/address.
func (m *Mosdns) RegisterECSCache() {
	m.ecsCache.Store(true)
}

// RequiresECSCacheIsolation disables question-only acceleration whenever an
// ECS handler or an enable_ecs cache can depend on inputs outside the question.
func (m *Mosdns) RequiresECSCacheIsolation() bool {
	return m.ecsCache.Load() || m.forwardECS.Load() != nil
}
