package cache

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"

	"github.com/IrineSistiana/mosdns/v5/coremain"
	"github.com/IrineSistiana/mosdns/v5/pkg/ecs"
	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/sequence"
	"github.com/miekg/dns"
)

// legacyEnableECSSuffix is used for enable_ecs without a registered ECS handler.
// Version 2 always records the source address, even if query ECS is present.
// Earlier keys lacked this identity and cannot safely be reused.
const legacyEnableECSSuffix = "mosdns-legacy-v2"

// Full-length explicit ECS can have the same bytes as the source-address
// fallback used by the historical enable_ecs format. Without enable_ecs its
// query ECS therefore needs its own namespace as well.
const explicitFullECSSuffix = "mosdns-query-ecs"

func isFullECSFragment(prefix string) bool {
	return len(prefix) == 7 && prefix[0] == 0 && prefix[1] == 1 && prefix[2] == 32 ||
		len(prefix) == 19 && prefix[0] == 0 && prefix[1] == 2 && prefix[2] == 128
}

// cachedECS stores the actual source prefix sent by the selected upstream,
// even when the response does not contain ECS. Only ECS-added entries allocate
// this compact metadata; the normal cache entry carries one nil pointer.
type cachedECS struct {
	prefix [19]byte
	size   uint8
}

func newCachedECS(prefix []byte) *cachedECS {
	c := &cachedECS{size: uint8(len(prefix))}
	copy(c.prefix[:], prefix)
	return c
}

func (c *cachedECS) bytes() []byte {
	if c == nil {
		return nil
	}
	return c.prefix[:c.size]
}

func (c *cachedECS) queryOPT() *dns.OPT {
	option, valid := decodeECSFragment(c.bytes())
	if !valid || option == nil {
		return nil
	}
	return &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}, Option: []dns.EDNS0{option}}
}

func restoreCachedECS(qCtx *query_context.Context, v *item) {
	if v.sentECS != nil {
		if opt := v.sentECS.queryOPT(); opt != nil {
			qCtx.SetForwardECS(opt, v.forwardedECS)
		} else {
			qCtx.MarkInvalidUpstreamECS()
		}
	}
}

// decodeDumpECS validates persisted ECS metadata before an imported response
// can be published to L2. Old per-upstream dumps without a sent prefix cannot
// reliably prove that their response came from the query stored under this key.
func decodeDumpECS(k key, opt *dns.OPT, entry *CachedEntry) (*cachedECS, bool) {
	base, suffix, valid := keyECSParts(k)
	if !valid {
		return nil, false
	}
	if _, valid := decodeECSFragment([]byte(base)); !valid {
		return nil, false
	}
	_, client, _, valid := parseForwardECSKey([]byte(suffix))
	if !valid {
		return nil, false
	}
	response, valid := ecs.SingleOption(opt)
	if !valid {
		return nil, false
	}
	if response != nil {
		if _, valid := ecs.Canonical(response, false); !valid {
			return nil, false
		}
	}
	if !entry.GetAddedEcs() {
		if entry.GetForwardedEcs() || len(entry.GetSentEcs()) != 0 {
			return nil, false
		}
		// Without recorded sent ECS, only the original query prefix can
		// establish the provenance of a response ECS in an older dump.
		if response != nil {
			prefix, _ := ecs.Canonical(response, false)
			return nil, base != "" && base == string(prefix)
		}
		return nil, true
	}
	if len(suffix) == 0 || len(entry.GetSentEcs()) == 0 {
		return nil, false
	}
	if query, valid := decodeECSFragment(entry.GetSentEcs()); !valid || query == nil {
		return nil, false
	}
	if base != "" && base != string(entry.GetSentEcs()) {
		return nil, false
	}
	if entry.GetForwardedEcs() {
		if client == nil {
			return nil, false
		}
		expected, _ := ecs.Canonical(client, true)
		if !bytes.Equal(expected, entry.GetSentEcs()) {
			return nil, false
		}
	}
	sent := newCachedECS(entry.GetSentEcs())
	return sent, ecs.ValidateResponse(sent.queryOPT(), opt)
}

func ecsOptionFragment(opt *dns.OPT) ([]byte, bool) {
	return ecs.KeyFragment(opt)
}

// decodeECSFragment restores a canonical key prefix, rejecting malformed dump
// entries as well as a noncanonical address or invalid family.
func decodeECSFragment(data []byte) (*dns.EDNS0_SUBNET, bool) {
	if len(data) == 0 {
		return nil, true
	}
	if len(data) < 3 {
		return nil, false
	}
	family := binary.BigEndian.Uint16(data[:2])
	mask := data[2]
	var address net.IP
	switch family {
	case 1:
		if mask > 32 {
			return nil, false
		}
		address = make(net.IP, net.IPv4len)
	case 2:
		if mask > 128 {
			return nil, false
		}
		address = make(net.IP, net.IPv6len)
	default:
		return nil, false
	}
	if len(data) != 3+(int(mask)+7)/8 {
		return nil, false
	}
	copy(address, data[3:])
	option := &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: family, SourceNetmask: mask, Address: address}
	canonical, valid := ecs.Canonical(option, true)
	return option, valid && bytes.Equal(data, canonical)
}

// The optional suffix follows the original cache key layout. Keeping it absent
// for installations without per-upstream ECS preserves their existing dumps.
func parseForwardECSKey(suffix []byte) (digest []byte, client *dns.EDNS0_SUBNET, addr netip.Addr, valid bool) {
	if len(suffix) == 0 {
		return nil, nil, netip.Addr{}, true
	}
	if len(suffix) < 18 {
		return nil, nil, netip.Addr{}, false
	}
	digest = suffix[:16]
	clientLen := int(suffix[16])
	if len(suffix) < 18+clientLen {
		return nil, nil, netip.Addr{}, false
	}
	client, valid = decodeECSFragment(suffix[17 : 17+clientLen])
	if !valid {
		return nil, nil, netip.Addr{}, false
	}
	identity := suffix[17+clientLen:]
	if int(identity[0]) != len(identity)-1 {
		return nil, nil, netip.Addr{}, false
	}
	id, valid := decodeECSFragment(identity[1:])
	if !valid {
		return nil, nil, netip.Addr{}, false
	}
	if id != nil {
		if (id.Family == 1 && id.SourceNetmask != 32) || (id.Family == 2 && id.SourceNetmask != 128) {
			return nil, nil, netip.Addr{}, false
		}
		addr, valid = netip.AddrFromSlice(id.Address)
		if !valid {
			return nil, nil, netip.Addr{}, false
		}
	}
	return digest, client, addr, true
}

func (c *Cache) currentForwardECSKey(k key) bool {
	base, suffix, valid := keyECSParts(k)
	if !valid {
		return false
	}
	if policy := c.forwardPolicy(); policy != nil {
		return len(suffix) >= 18 && suffix[:16] == string(policy.Digest[:])
	}
	if len(suffix) == 0 {
		// Untagged enable_ecs entries are unreachable after the tagged format
		// was introduced. An untagged full-length ECS is also ambiguous with a
		// historical source-address fallback, so only preserve unambiguous
		// ordinary and partial-ECS entries when enable_ecs is disabled.
		return !c.args.EnableECS && !isFullECSFragment(base)
	}
	if !c.args.EnableECS {
		return isFullECSFragment(base) && suffix == explicitFullECSSuffix+"\x00\x00"
	}
	if len(suffix) < 18 || suffix[:16] != legacyEnableECSSuffix {
		return false
	}
	_, _, _, valid = parseForwardECSKey([]byte(suffix))
	return valid
}

func (c *Cache) cachedECSMatchesPolicy(k key, v *item) bool {
	if v == nil || v.addedECS != (v.sentECS != nil) || (v.forwardedECS && v.sentECS == nil) || !c.currentForwardECSKey(k) {
		return false
	}
	if v.sentECS == nil && v.upstreamOpt == nil {
		return true
	}
	base, suffix, _ := keyECSParts(k)
	if v.sentECS == nil {
		option, valid := ecs.SingleOption(v.upstreamOpt)
		if !valid || option == nil {
			return valid
		}
		prefix, valid := ecs.Canonical(option, false)
		return valid && base != "" && base == string(prefix)
	}
	_, client, addr, valid := parseForwardECSKey([]byte(suffix))
	if !valid {
		return false
	}
	prefix := v.sentECS.bytes()
	if (base != "" && base != string(prefix)) || !ecs.ValidateResponse(v.sentECS.queryOPT(), v.upstreamOpt) {
		return false
	}
	if v.forwardedECS {
		expected, valid := ecs.Canonical(client, true)
		return valid && bytes.Equal(expected, prefix)
	}
	policy := c.forwardPolicy()
	return base == string(prefix) || (policy != nil && policy.AllowsLocalECS(prefix, addr))
}

func allowsExistingECS(policy *coremain.ForwardECSPolicy, base string, client *dns.EDNS0_SUBNET, addr netip.Addr, prefix []byte) bool {
	if base != "" {
		return base == string(prefix)
	}
	if clientPrefix, valid := ecs.Canonical(client, true); valid && bytes.Equal(clientPrefix, prefix) {
		return true
	}
	return policy != nil && policy.AllowsLocalECS(prefix, addr)
}

func (c *Cache) forwardPolicy() *coremain.ForwardECSPolicy {
	if c.manager != nil {
		global := c.manager.CacheECSPolicy(true)
		if !c.args.EnableECS && c.activeRefreshExec == nil {
			if binding := c.ecsBinding.Load(); binding != nil && binding.policy != nil {
				if global != nil || binding.policy.HasECS() {
					return binding.policy
				}
			}
		}
		return global
	}
	return nil
}

type cacheECSBinding struct {
	policy *coremain.ForwardECSPolicy
}

// Once a cache is used by different or unknown continuations, keep the
// conservative policy for its lifetime. Binding runs before plugin readiness.
func (c *Cache) bindECSContinuation(next sequence.ChainWalker) {
	if c.manager == nil || c.args.EnableECS || c.activeRefreshExec != nil {
		return
	}
	policy := next.DirectECSPolicy()
	for {
		old := c.ecsBinding.Load()
		if old != nil {
			if old.policy == nil || (policy != nil && old.policy.Digest == policy.Digest) {
				return
			}
			policy = nil
		}
		if c.ecsBinding.CompareAndSwap(old, &cacheECSBinding{policy: policy}) {
			return
		}
	}
}

// Startup loads the dump before the full plugin configuration is known. Once
// it is ready, release obsolete namespaces rather than keeping unreachable
// entries (and their refresh metadata) until TTL expiry on a small device.
func (c *Cache) ensureECSNamespaceReady() {
	if c.manager == nil || !c.manager.PluginsLoaded() {
		return
	}
	c.ecsNamespaceReady.Do(func() {
		c.flushMu.Lock()
		defer c.flushMu.Unlock()
		if c.lifecycleCtx.Err() != nil {
			return
		}
		c.backend.ExpireWhere(func(k key, v *item) bool {
			return !c.cachedECSMatchesPolicy(k, v)
		})
		c.activeRestoreMu.Lock()
		for k, entry := range c.activeRestore {
			if !c.cachedECSMatchesPolicy(k, entry.item) {
				delete(c.activeRestore, k)
			}
		}
		c.activeRestoreMu.Unlock()
		c.activeRemoved.Range(func(rawK, old any) bool {
			k, validKey := rawK.(key)
			v, validItem := old.(*item)
			if !validKey || !validItem || v == nil || !c.cachedECSMatchesPolicy(k, v) {
				c.activeRemoved.CompareAndDelete(rawK, old)
			}
			return true
		})
	})
}

func keyECSParts(k key) (base, suffix string, valid bool) {
	if len(k) < 8 || k[5] == 0 {
		return "", "", false
	}
	offset := 6 + int(k[5])
	if len(k) < offset+2 {
		return "", "", false
	}
	length := int(k[offset])<<8 | int(k[offset+1])
	offset += 2
	if length > 19 || len(k) < offset+length {
		return "", "", false
	}
	return string(k[offset : offset+length]), string(k[offset+length:]), true
}

// replayMatchesKey prevents a refresh reconstructed with different request
// inputs (or a superseded configuration) from querying for the old key.
func (c *Cache) replayMatchesKey(k key, qCtx *query_context.Context) bool {
	policy := c.forwardPolicy()
	if policy == nil {
		if !c.currentForwardECSKey(k) {
			return false
		}
		_, suffix, _ := keyECSParts(k)
		if len(suffix) == 0 {
			// Reaching here means currentForwardECSKey already established that
			// this is an unambiguous historical entry used with enable_ecs off.
			return true
		}
		buf, pooled := getMsgKeyBytes(qCtx.Q(), qCtx, c.args.EnableECS, nil)
		if pooled == nil {
			return false
		}
		defer keyBufferPool.Put(pooled)
		return string(buf) == string(k)
	}
	buf, pooled := getMsgKeyBytes(qCtx.Q(), qCtx, c.args.EnableECS, policy)
	if pooled == nil {
		return false
	}
	defer keyBufferPool.Put(pooled)
	return string(buf) == string(k)
}

// prepareCacheEntryForKey checks inputs at the end of a continuation, in
// addition to the ECS response validation against the actual upstream query.
// A plugin may have altered query OPT on the way to forward; that is allowed,
// but changing the original client ECS/address must not populate the old key.
func (c *Cache) prepareCacheEntryForKey(k key, qCtx *query_context.Context, allowTransientFailure bool) (*preparedCacheEntry, bool) {
	policy := c.forwardPolicy()
	if !c.currentForwardECSKey(k) {
		return nil, false
	}
	queryOpt, forwarded := qCtx.ForwardECS()
	if policy == nil && !c.args.EnableECS {
		// There is no client provenance in ordinary keys. A locally ECS-added
		// or client-forwarded response must not populate this shared key.
		if queryOpt != nil {
			return nil, false
		}
		return c.prepareCacheEntry(qCtx, allowTransientFailure)
	}
	base, suffix, _ := keyECSParts(k)
	_, client, addr, valid := parseForwardECSKey([]byte(suffix))
	if !valid {
		return nil, false
	}
	if c.args.EnableECS || policy.UsesClientECS() {
		actual, valid := ecsOptionFragment(qCtx.ClientOpt())
		var expected []byte
		if client != nil {
			expected, _ = ecs.Canonical(client, true)
		}
		if !valid || !bytes.Equal(actual, expected) {
			return nil, false
		}
	}
	if (c.args.EnableECS || policy.UsesClientAddress()) && addr != qCtx.ServerMeta.ClientAddr.Unmap().WithZone("") {
		return nil, false
	}
	if queryOpt == nil && (c.args.EnableECS || policy != nil) && qCtx.EchoedClientECS() {
		// A legacy handler can echo a validated client ECS without recording
		// its provenance. Retain it for this cache and any enclosing cache.
		qCtx.SetForwardECS(copyOPT(qCtx.ClientOpt()), true)
		queryOpt, forwarded = qCtx.ForwardECS()
	}
	if forwarded {
		actual, valid := ecsOptionFragment(queryOpt)
		if client == nil || !valid {
			return nil, false
		}
		expected, _ := ecs.Canonical(client, true)
		if !bytes.Equal(actual, expected) || (base != "" && base != string(actual)) {
			return nil, false
		}
	} else if queryOpt != nil {
		actual, valid := ecsOptionFragment(queryOpt)
		if !valid || (base != "" && base != string(actual)) || (base == "" && (policy == nil || !policy.AllowsLocalECS(actual, addr))) {
			return nil, false
		}
	} else {
		actual, valid := ecsOptionFragment(qCtx.QOpt())
		if !valid || (len(actual) != 0 && !allowsExistingECS(policy, base, client, addr, actual)) {
			return nil, false
		}
		if len(actual) != 0 && base == "" {
			// A legacy handler downstream of this cache installed ECS. Preserve
			// the actual sent prefix even when there was no ECS in the response.
			// An enclosing cache can then validate a hit without a mutated QOpt.
			sent := newCachedECS(actual).queryOPT()
			local := policy != nil && policy.AllowsLocalECS(actual, addr)
			qCtx.SetForwardECS(sent, !local)
		}
	}
	return c.prepareCacheEntry(qCtx, allowTransientFailure)
}
