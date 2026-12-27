package cache

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"

	"github.com/IrineSistiana/mosdns/v5/coremain"
	"github.com/IrineSistiana/mosdns/v5/pkg/ecs"
	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/miekg/dns"
)

// legacyEnableECSSuffix namespaces keys written by the original enable_ecs
// mode. Its client and identity fields have the same wire layout as a forward
// policy suffix, but a reserved 16-byte namespace separates it from configured
// policy digests and makes the fallback identity unambiguous.
const legacyEnableECSSuffix = "mosdns-legacyecs"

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
		return nil, !entry.GetForwardedEcs() && len(entry.GetSentEcs()) == 0
	}
	if len(suffix) == 0 || len(entry.GetSentEcs()) == 0 {
		return nil, false
	}
	if query, valid := decodeECSFragment(entry.GetSentEcs()); !valid || query == nil {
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
	option, valid := ecs.SingleOption(opt)
	if !valid || option == nil {
		return nil, valid
	}
	return ecs.Canonical(option, true)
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
	policy := c.forwardPolicy()
	if policy == nil {
		if v.sentECS == nil {
			return true
		}
		// Legacy ECS handlers used to echo a client ECS without recording that
		// provenance. The cache now records it on the same tagged key so dump
		// restore and cache hits can reproduce the validated echo.
		if !c.args.EnableECS || !v.forwardedECS {
			return false
		}
		_, suffix, _ := keyECSParts(k)
		if len(suffix) < 18 {
			return false
		}
		_, client, _, valid := parseForwardECSKey([]byte(suffix))
		expected, canonical := ecs.Canonical(client, true)
		return valid && canonical && bytes.Equal(expected, v.sentECS.bytes()) &&
			ecs.ValidateResponse(v.sentECS.queryOPT(), v.upstreamOpt)
	}
	if v.sentECS == nil && v.upstreamOpt == nil {
		return true
	}
	base, suffix, _ := keyECSParts(k)
	_, client, addr, valid := parseForwardECSKey([]byte(suffix))
	if !valid {
		return false
	}
	if v.sentECS != nil {
		if v.forwardedECS {
			expected, valid := ecs.Canonical(client, true)
			return valid && bytes.Equal(expected, v.sentECS.bytes())
		}
		return policy.AllowsLocalECS(v.sentECS.bytes(), addr)
	}
	// An earlier handler may have installed ECS before forward. Validate
	// legacy response metadata in the new namespace against its possible
	// inputs as well, even though forward did not add that ECS itself.
	option, valid := ecs.SingleOption(v.upstreamOpt)
	if !valid || option == nil {
		return valid
	}
	prefix, valid := ecs.Canonical(option, false)
	return valid && allowsExistingECS(policy, base, client, addr, prefix)
}

func allowsExistingECS(policy *coremain.ForwardECSPolicy, base string, client *dns.EDNS0_SUBNET, addr netip.Addr, prefix []byte) bool {
	if base == string(prefix) {
		return true
	}
	if clientPrefix, valid := ecs.Canonical(client, true); valid && bytes.Equal(clientPrefix, prefix) {
		return true
	}
	return policy.AllowsLocalECS(prefix, addr)
}

func (c *Cache) forwardPolicy() *coremain.ForwardECSPolicy {
	if c.manager != nil {
		return c.manager.ForwardECSPolicy()
	}
	return nil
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
	queryOpt, forwarded := qCtx.ForwardECS()
	if policy == nil {
		// Unmanaged programmatic forward instances cannot supply a namespace
		// before lookup. Never publish their locally generated ECS response
		// under a shared legacy key, even without a response ECS option.
		if queryOpt != nil || !c.currentForwardECSKey(k) {
			return nil, false
		}
		if c.args.EnableECS && qCtx.EchoedClientECS() {
			// Older ECS handlers echo without setting ForwardECS. Record the
			// validated client ECS now so cache hits and dump restores can
			// reproduce that exact response option.
			if _, valid := ecs.SingleOption(qCtx.ClientOpt()); !valid {
				return nil, false
			}
			qCtx.SetForwardECS(copyOPT(qCtx.ClientOpt()), true)
		}
		return c.prepareCacheEntry(qCtx, allowTransientFailure)
	}
	if !c.currentForwardECSKey(k) {
		return nil, false
	}
	base, suffix, _ := keyECSParts(k)
	_, client, addr, valid := parseForwardECSKey([]byte(suffix))
	if !valid {
		return nil, false
	}
	if policy.Forward || c.args.EnableECS {
		actual, valid := ecsOptionFragment(qCtx.ClientOpt())
		var expected []byte
		if client != nil {
			expected, _ = ecs.Canonical(client, true)
		}
		if !valid || !bytes.Equal(actual, expected) {
			return nil, false
		}
	}
	if (policy.Send || c.args.EnableECS) && addr != qCtx.ServerMeta.ClientAddr.Unmap().WithZone("") {
		return nil, false
	}
	if forwarded {
		actual, valid := ecsOptionFragment(queryOpt)
		if client == nil || !valid {
			return nil, false
		}
		expected, _ := ecs.Canonical(client, true)
		if !bytes.Equal(actual, expected) {
			return nil, false
		}
	} else if queryOpt != nil {
		actual, valid := ecsOptionFragment(queryOpt)
		if !valid || !policy.AllowsLocalECS(actual, addr) {
			return nil, false
		}
	} else {
		actual, valid := ecsOptionFragment(qCtx.QOpt())
		if !valid || (len(actual) != 0 && !allowsExistingECS(policy, base, client, addr, actual)) {
			return nil, false
		}
	}
	return c.prepareCacheEntry(qCtx, allowTransientFailure)
}
