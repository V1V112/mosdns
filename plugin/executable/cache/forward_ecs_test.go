package cache

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/IrineSistiana/mosdns/v5/coremain"
	"github.com/IrineSistiana/mosdns/v5/pkg/ecs"
	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/ecs_handler"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/sequence"
	"github.com/miekg/dns"
)

func TestForwardECSWithLegacyHandlerBeforeForward(t *testing.T) {
	plugins := map[string]any{}
	m := coremain.NewTestMosdnsWithPlugins(plugins)
	m.RegisterForwardECS("resolver", []coremain.UpstreamOverrideConfig{{Enabled: true, ECS: &ecs.Args{Preset: "203.0.113.1"}}})
	legacy, err := ecs_handler.Init(coremain.NewBP("legacy", m), &ecs_handler.Args{Forward: true})
	if err != nil {
		t.Fatal(err)
	}
	plugins["legacy"] = legacy
	// Both client prefixes must fit even if they hash to the same shard.
	c := newDormantActiveCache(t, &Args{Size: 2 * shardCount, LazyCacheTTL: 600}, Opts{BQ: sequence.NewBQ(m, m.Logger())})
	defer c.Close()
	plugins["cache"] = c
	calls := 0
	plugins["resolver"] = sequence.ExecutableFunc(func(_ context.Context, qc *query_context.Context) error {
		calls++
		option, _ := ecs.SingleOption(qc.QOpt())
		if option == nil {
			return fmt.Errorf("legacy ECS was not installed")
		}
		r := testAResponse(t, qc.Q(), "192.0.2.1", 120)
		r.Extra = append(r.Extra, ecs.CopyOPT(qc.QOpt()))
		qc.SetResponse(r)
		return nil
	})
	flow, err := sequence.NewSequence(coremain.NewBP("mixed", m), []sequence.RuleArgs{{Exec: "$cache"}, {Exec: "$legacy"}, {Exec: "$resolver"}})
	if err != nil {
		t.Fatal(err)
	}
	query := func(prefix string) *query_context.Context {
		t.Helper()
		qc := forwardECSQuery("192.0.2.5", prefix)
		if err := flow.Exec(context.Background(), qc); err != nil {
			t.Fatal(err)
		}
		response, valid := ecs.ValidatedResponse(qc.ClientOpt(), qc.RespOpt())
		if !valid || response == nil {
			t.Fatal("mixed ECS cache lost or crossed the client echo")
		}
		return qc
	}
	query("198.51.100.1")
	query("203.0.113.1")
	query("198.51.100.2")
	if calls != 2 {
		t.Fatalf("mixed legacy/forward cache calls = %d, want 2", calls)
	}
	original := forwardECSQuery("192.0.2.5", "198.51.100.3")
	k := policyKey(t, original, m.ForwardECSPolicy())
	stored, _, ok := c.backend.Get(k)
	if !ok || stored.sentECS == nil || !stored.forwardedECS {
		t.Fatal("legacy-generated ECS missing from mixed cache entry")
	}
	c.removeL1IfSource(k, stored)
	query("198.51.100.3")
	if calls != 2 {
		t.Fatal("mixed ECS L2 did not retain the echo")
	}
	// Force the lazy-refresh metadata recovery path after the original
	// container is evicted. The legacy handler mutates QOpt during resolution.
	c.activeMu.Lock()
	meta := c.activeMeta[k]
	next := meta.next.Fork()
	c.removeActiveMetaLocked(k, meta)
	c.activeMu.Unlock()
	c.runLazyUpdateTask(&lazyTask{k: k, expected: stored, qCtx: original.CopyWithoutResponse(), nextBase: next, next: next.Fork(), epoch: c.refreshEpoch.Load(), flight: refreshFlightKey{k: k, generation: stored.generation}})
	c.activeMu.RLock()
	updatedMeta := c.activeMeta[k]
	c.activeMu.RUnlock()
	replay := replayContextForTest(t, updatedMeta)
	if policyKey(t, replay, m.ForwardECSPolicy()) != k {
		t.Fatal("lazy refresh captured the mutated query instead of original input")
	}
}

func TestForwardECSSentPrefixWithoutResponseOption(t *testing.T) {
	m := coremain.NewTestMosdnsWithPlugins(nil)
	m.RegisterForwardECS("resolver", []coremain.UpstreamOverrideConfig{{Enabled: true, ECS: &ecs.Args{Send: true}}})
	c := newCacheForTest(t, &Args{Size: 32}, Opts{BQ: sequence.NewBQ(m, m.Logger())})
	defer c.Close()
	qc := forwardECSQuery("192.0.2.1", "")
	k := policyKey(t, qc, m.ForwardECSPolicy())
	opt := ecs.CopyOPT(qc.QOpt())
	opt.Option = append(opt.Option, &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.ParseIP("192.0.2.1")})
	qc.SetResponse(testAResponse(t, qc.Q(), "192.0.2.9", 120))
	qc.SetForwardECS(opt, false)
	prepared, ok := c.prepareCacheEntryForKey(k, qc, false)
	if !ok || !c.commitPrepared(k, nil, 0, prepared) {
		t.Fatal("ECS answer without response option was not cached")
	}
	// Both L1 and L2 must retain selected query metadata on a cache hit.
	for i := 0; i < 2; i++ {
		hit := forwardECSQuery("192.0.2.1", "")
		if err := c.Exec(context.Background(), hit, sequence.ChainWalker{}); err != nil {
			t.Fatal(err)
		}
		sent, forwarded := hit.ForwardECS()
		if hit.R() == nil || forwarded || !ecs.SameQuery(sent, opt) {
			t.Fatal("cache hit lost sent ECS without response option")
		}
		c.removeL1IfSource(k, prepared.item)
	}
	buf := new(bytes.Buffer)
	if _, err := c.writeDump(buf); err != nil {
		t.Fatal(err)
	}
	entries, err := c.decodeDump(buf)
	if err != nil || len(entries) != 1 || !bytes.Equal(entries[0].item.sentECS.bytes(), prepared.item.sentECS.bytes()) {
		t.Fatalf("dump lost actual source prefix: %v", err)
	}
	// A cache without the ECS namespace must never store a local ECS
	// response under the ordinary domain-only key.
	unmanaged := newCacheForTest(t, &Args{Size: 16}, Opts{})
	defer unmanaged.Close()
	if _, ok := unmanaged.prepareCacheEntryForKey(testCacheKey(t, qc), qc, false); ok {
		t.Fatal("unmanaged cache accepted locally generated ECS")
	}
	qc.ServerMeta.ClientAddr = netip.MustParseAddr("198.51.100.9")
	if _, ok := c.prepareCacheEntryForKey(k, qc, false); ok {
		t.Fatal("changed client identity was committed under the old key")
	}
	qc.ServerMeta.ClientAddr = netip.MustParseAddr("192.0.2.1")
	wrongOpt := ecs.CopyOPT(opt)
	wrongOpt.Option[0].(*dns.EDNS0_SUBNET).Address = net.ParseIP("198.51.100.1")
	qc.SetForwardECS(wrongOpt, false)
	if _, ok := c.prepareCacheEntryForKey(k, qc, false); ok {
		t.Fatal("actual send prefix from a different client was committed")
	}
	previous := forwardECSQuery("192.0.2.1", "")
	previous.QOpt().Option = append(previous.QOpt().Option, wrongOpt.Option[0])
	previous.SetResponse(testAResponse(t, previous.Q(), "192.0.2.9", 120))
	if _, ok := c.prepareCacheEntryForKey(k, previous, false); ok {
		t.Fatal("untracked query ECS introduced downstream was committed")
	}
}

func TestForwardECSDumpRejectsInconsistentMetadata(t *testing.T) {
	m := coremain.NewTestMosdnsWithPlugins(nil)
	m.RegisterForwardECS("resolver", []coremain.UpstreamOverrideConfig{{Enabled: true, ECS: &ecs.Args{Forward: true}}})
	c := newCacheForTest(t, &Args{Size: 32}, Opts{BQ: sequence.NewBQ(m, m.Logger())})
	defer c.Close()
	qc := forwardECSQuery("192.0.2.1", "198.51.100.9")
	k := policyKey(t, qc, m.ForwardECSPolicy())
	r := testAResponse(t, qc.Q(), "192.0.2.9", 120)
	r.Extra = append(r.Extra, ecs.CopyOPT(qc.ClientOpt()))
	wire, err := r.Pack()
	if err != nil {
		t.Fatal(err)
	}
	prefix, _ := ecsOptionFragment(qc.ClientOpt())
	wrong := append([]byte(nil), prefix...)
	wrong[3] ^= 1
	for _, tc := range []struct {
		name             string
		sent             []byte
		added, forwarded bool
		want             int
	}{
		{"valid", prefix, true, true, 1},
		{"missing-prefix", nil, true, true, 0},
		{"incorrect-prefix", wrong, true, true, 0},
		{"invalid-flags", prefix, false, true, 0},
		{"incorrect-preset-prefix", wrong, true, false, 0},
		{"unconfigured-local-prefix", prefix, true, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dump := encodeLegacyDumpEntry(t, &CachedEntry{Key: []byte(k), Msg: wire, CacheExpirationTime: time.Now().Add(time.Hour).Unix(), MsgExpirationTime: time.Now().Add(time.Hour).Unix(), MsgStoredTime: time.Now().Unix(), AddedEcs: tc.added, ForwardedEcs: tc.forwarded, SentEcs: tc.sent})
			entries, err := c.decodeDump(bytes.NewReader(dump))
			if err != nil || len(entries) != tc.want {
				t.Fatalf("decoded entries = %d, err = %v, want %d", len(entries), err, tc.want)
			}
		})
	}
}

func TestForwardECSRefreshRejectsWrongReplayNamespace(t *testing.T) {
	m := coremain.NewTestMosdnsWithPlugins(nil)
	m.RegisterForwardECS("resolver", []coremain.UpstreamOverrideConfig{{Enabled: true, ECS: &ecs.Args{Send: true}}})
	c := newCacheForTest(t, &Args{Size: 32}, Opts{BQ: sequence.NewBQ(m, m.Logger())})
	defer c.Close()
	first := forwardECSQuery("192.0.2.1", "")
	other := forwardECSQuery("198.51.100.1", "")
	k := policyKey(t, first, m.ForwardECSPolicy())
	if c.replayMatchesKey(k, other) || !c.replayMatchesKey(k, first) {
		t.Fatal("refresh accepted request from another source-address namespace")
	}
	legacy := testCacheKey(t, first)
	prepared := testPreparedA(t, first.Q(), "192.0.2.9", time.Hour)
	if !c.commitPrepared(legacy, nil, 0, prepared) {
		t.Fatal("failed to seed obsolete namespace")
	}
	c.ensureECSNamespaceReady()
	if _, _, ok := c.backend.Get(legacy); ok {
		t.Fatal("startup retained unreachable old namespace")
	}
}

func forwardECSQuery(clientAddr, prefix string) *query_context.Context {
	q := new(dns.Msg).SetQuestion("local-ecs.example.", dns.TypeA).SetEdns0(1232, false)
	if prefix != "" {
		q.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.ParseIP(prefix)}}
	}
	qc := query_context.NewContext(q)
	qc.ServerMeta.ClientAddr = netip.MustParseAddr(clientAddr)
	return qc
}

func forwardECSClientQuery(clientAddr string, prefix *dns.EDNS0_SUBNET) *query_context.Context {
	q := new(dns.Msg).SetQuestion("local-ecs.example.", dns.TypeA).SetEdns0(1232, false)
	if prefix != nil {
		q.IsEdns0().Option = []dns.EDNS0{ecs.CloneSubnet(prefix)}
	}
	qc := query_context.NewContext(q)
	qc.ServerMeta.ClientAddr = netip.MustParseAddr(clientAddr)
	return qc
}

func legacyEnableECSKey(t *testing.T, qc *query_context.Context, policies ...*coremain.ForwardECSPolicy) key {
	t.Helper()
	wire, pooled := getMsgKeyBytes(qc.Q(), qc, true, policies...)
	if pooled == nil {
		t.Fatal("missing legacy enable_ecs key")
	}
	defer keyBufferPool.Put(pooled)
	return key(string(wire))
}

// historicalEnableECSFallbackKey reconstructs the untagged key emitted by the
// old enable_ecs implementation when no query ECS was present. It is kept in
// tests so upgrades can prove that this ambiguous format is never reused for a
// full-length explicit ECS.
func historicalEnableECSFallbackKey(t *testing.T, qc *query_context.Context) key {
	t.Helper()
	identity := getClientIdentitySubnet(qc)
	if len(identity) == 0 {
		t.Fatal("missing client identity")
	}
	ordinary, pooled := getMsgKeyBytes(qc.Q(), qc, false, nil)
	if pooled == nil || len(ordinary) < 2 {
		t.Fatal("missing ordinary cache key")
	}
	buf := append([]byte(nil), ordinary[:len(ordinary)-2]...)
	keyBufferPool.Put(pooled)
	buf = append(buf, byte(len(identity)>>8), byte(len(identity)))
	buf = append(buf, identity...)
	return key(string(buf))
}

func ecsFragmentOf(t *testing.T, opt *dns.OPT) []byte {
	t.Helper()
	fragment, valid := ecsOptionFragment(opt)
	if !valid {
		t.Fatal("invalid OPT ECS option")
	}
	return fragment
}

func TestLegacyEnableECSKeyDistinguishesClientAddressFromExplicitECS(t *testing.T) {
	const client = "192.0.2.1"
	fullClient := &dns.EDNS0_SUBNET{
		Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 32, Address: net.ParseIP(client).To4(),
	}
	fullFragment, valid := ecs.Canonical(fullClient, true)
	if !valid {
		t.Fatal("invalid full-client ECS fixture")
	}
	tests := []struct {
		name               string
		query              func() *query_context.Context
		wantQueryFragment  []byte
		wantClientFragment []byte
		wantServer         netip.Addr
	}{
		{name: "source address fallback", query: func() *query_context.Context { return forwardECSQuery(client, "") }, wantServer: netip.MustParseAddr(client)},
		{name: "client ECS before cache", query: func() *query_context.Context { return forwardECSClientQuery(client, fullClient) }, wantClientFragment: fullFragment, wantServer: netip.MustParseAddr(client)},
		{name: "query ECS before cache", query: func() *query_context.Context {
			qc := forwardECSQuery(client, "")
			qc.QOpt().Option = append(qc.QOpt().Option, ecs.CloneSubnet(fullClient))
			return qc
		}, wantQueryFragment: fullFragment, wantServer: netip.MustParseAddr(client)},
		{name: "same query ECS from another client", query: func() *query_context.Context {
			qc := forwardECSQuery("192.0.2.2", "")
			qc.QOpt().Option = append(qc.QOpt().Option, ecs.CloneSubnet(fullClient))
			return qc
		}, wantQueryFragment: fullFragment, wantServer: netip.MustParseAddr("192.0.2.2")},
	}
	keys := make(map[key]string, len(tests))
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			qc := tc.query()
			k := legacyEnableECSKey(t, qc)
			if other, exists := keys[k]; exists {
				t.Fatalf("key collides with %q", other)
			}
			keys[k] = tc.name
			restored, ok := queryContextFromKey(k)
			if !ok {
				t.Fatal("failed to restore legacy enable_ecs key")
			}
			if restored.ServerMeta.ClientAddr != tc.wantServer {
				t.Fatalf("restored client = %v, want %v", restored.ServerMeta.ClientAddr, tc.wantServer)
			}
			if got := ecsFragmentOf(t, restored.QOpt()); !bytes.Equal(got, tc.wantQueryFragment) {
				t.Fatalf("restored query ECS = %x, want %x", got, tc.wantQueryFragment)
			}
			if got := ecsFragmentOf(t, restored.ClientOpt()); !bytes.Equal(got, tc.wantClientFragment) {
				t.Fatalf("restored client ECS = %x, want %x", got, tc.wantClientFragment)
			}
			if got := legacyEnableECSKey(t, restored); got != k {
				t.Fatal("restoring an enable_ecs key changed its value")
			}
			replay, err := restored.SnapshotForReplay()
			if err != nil {
				t.Fatal(err)
			}
			again, err := replay.ContextForReplay()
			if err != nil || legacyEnableECSKey(t, again) != k {
				t.Fatalf("replay changed enable_ecs key: %v", err)
			}
			if c := (&Cache{args: &Args{EnableECS: true}}); !c.replayMatchesKey(k, again) {
				t.Fatal("active refresh accepted a replay from another ECS input")
			}
		})
	}
	// IPv6 full-length ECS also needs separate query and client/source fields.
	v6 := "2001:db8::1234"
	fullV6 := &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 2, SourceNetmask: 128, Address: net.ParseIP(v6)}
	plain := legacyEnableECSKey(t, forwardECSQuery(v6, ""))
	explicit := legacyEnableECSKey(t, forwardECSClientQuery(v6, fullV6))
	if plain == explicit {
		t.Fatal("IPv6 source address collided with explicit /128 ECS")
	}
	qc, ok := queryContextFromKey(explicit)
	if !ok || qc.ServerMeta.ClientAddr.String() != v6 || legacyEnableECSKey(t, qc) != explicit {
		t.Fatal("IPv6 legacy ECS key did not round trip")
	}
}

func TestUntaggedECSKeyCompatibilityAvoidsAmbiguousKeys(t *testing.T) {
	const client = "192.0.2.1"
	ordinary := forwardECSQuery(client, "")
	ordinaryKey := testCacheKey(t, ordinary)
	partial := forwardECSQuery(client, "")
	partial.QOpt().Option = append(partial.QOpt().Option, &dns.EDNS0_SUBNET{
		Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.ParseIP("198.51.100.1"),
	})
	partialKey := testCacheKey(t, partial)
	fallbackKey := historicalEnableECSFallbackKey(t, ordinary)

	disabled := &Cache{args: &Args{}}
	for name, k := range map[string]key{"ordinary": ordinaryKey, "partial ECS": partialKey} {
		restored, ok := queryContextFromKey(k)
		if !ok || !disabled.currentForwardECSKey(k) || !disabled.replayMatchesKey(k, restored) {
			t.Fatalf("unambiguous historical %s key was not preserved", name)
		}
	}
	if disabled.currentForwardECSKey(fallbackKey) {
		t.Fatal("disabled cache accepted an ambiguous historical full-address key")
	}

	enabled := &Cache{args: &Args{EnableECS: true}}
	if enabled.currentForwardECSKey(fallbackKey) || enabled.currentForwardECSKey(partialKey) {
		t.Fatal("enable_ecs retained an untagged key unreachable by the new namespace")
	}
	policy := &coremain.ForwardECSPolicy{Digest: [16]byte{1}, Forward: true}
	if disabled.currentForwardECSKey(policyKey(t, forwardECSQuery(client, "198.51.100.1"), policy)) {
		t.Fatal("legacy cache accepted a key from the forward policy namespace")
	}
}

func TestExplicitFullECSWithoutEnableECSUsesIsolatedKey(t *testing.T) {
	const client = "192.0.2.1"
	fallback := forwardECSQuery(client, "")
	oldFallbackKey := historicalEnableECSFallbackKey(t, fallback)

	explicit := forwardECSQuery(client, "")
	explicit.QOpt().Option = append(explicit.QOpt().Option, &dns.EDNS0_SUBNET{
		Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 32, Address: net.ParseIP(client).To4(),
	})
	newWire, pooled := getMsgKeyBytes(explicit.Q(), explicit, false, nil)
	if pooled == nil {
		t.Fatal("missing explicit full ECS key")
	}
	newKey := key(string(newWire))
	keyBufferPool.Put(pooled)
	if newKey == oldFallbackKey {
		t.Fatal("full explicit ECS reused the historical source-address fallback key")
	}

	c := &Cache{args: &Args{}}
	if !c.currentForwardECSKey(newKey) {
		t.Fatal("new explicit full ECS namespace was rejected")
	}
	restored, ok := queryContextFromKey(newKey)
	if !ok || !c.replayMatchesKey(newKey, restored) {
		t.Fatal("new explicit full ECS key could not be refreshed")
	}
	if option, valid := ecs.SingleOption(restored.QOpt()); !valid || option == nil || option.SourceNetmask != 32 {
		t.Fatalf("restored explicit full ECS = %v, valid=%v", option, valid)
	}
}

func TestLegacyEnableECSEchoSurvivesCacheHitL2AndDump(t *testing.T) {
	plugins := map[string]any{}
	m := coremain.NewTestMosdnsWithPlugins(plugins)
	legacy, err := ecs_handler.Init(coremain.NewBP("legacy", m), &ecs_handler.Args{Forward: true})
	if err != nil {
		t.Fatal(err)
	}
	plugins["legacy"] = legacy
	clientECS := &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.ParseIP("198.51.100.1")}
	calls := 0
	plugins["resolver"] = sequence.ExecutableFunc(func(_ context.Context, qc *query_context.Context) error {
		calls++
		option, valid := ecs.SingleOption(qc.QOpt())
		if !valid || option == nil {
			t.Fatal("legacy handler did not install client ECS")
		}
		r := testAResponse(t, qc.Q(), "192.0.2.9", 120)
		r.Extra = append(r.Extra, ecs.CopyOPT(qc.QOpt()))
		qc.SetResponse(r)
		return nil
	})
	opts := Opts{BQ: sequence.NewBQ(m, m.Logger())}
	c := newDormantActiveCache(t, &Args{Size: 32, EnableECS: true, LazyCacheTTL: 600}, opts)
	defer c.Close()
	inner := newCacheForTest(t, &Args{Size: 32, EnableECS: true}, opts)
	defer inner.Close()
	plugins["cache"] = c
	plugins["inner"] = inner
	flow, err := sequence.NewSequence(coremain.NewBP("legacy-echo", m), []sequence.RuleArgs{{Exec: []any{"$cache", "$inner", "$legacy", "$resolver"}}})
	if err != nil {
		t.Fatal(err)
	}
	run := func(target *Cache) {
		t.Helper()
		qc := forwardECSClientQuery("192.0.2.1", clientECS)
		if target == c {
			if err := flow.Exec(context.Background(), qc); err != nil {
				t.Fatal(err)
			}
		} else if err := target.Exec(context.Background(), qc, sequence.ChainWalker{}); err != nil {
			t.Fatal(err)
		}
		option, valid := ecs.SingleOption(qc.RespOpt())
		if !valid || option == nil || qc.R() == nil {
			t.Fatalf("response lost validated ECS echo: option=%v valid=%v", option, valid)
		}
	}

	run(c)
	k := legacyEnableECSKey(t, forwardECSClientQuery("192.0.2.1", clientECS), c.forwardPolicy())
	stored, _, ok := c.backend.Get(k)
	if !ok || stored.sentECS == nil || !stored.forwardedECS {
		t.Fatal("legacy validated echo was not persisted as cache provenance")
	}
	if v, _, ok := inner.backend.Get(k); !ok || !v.forwardedECS {
		t.Fatal("inner legacy cache did not persist ECS provenance")
	}
	if !m.RequiresECSCacheIsolation() {
		t.Fatal("legacy ECS cache did not disable question-only acceleration")
	}
	run(c) // L1 hit
	c.removeL1IfSource(k, stored)
	run(c) // L2 hit
	if calls != 1 {
		t.Fatalf("resolver calls after L1/L2 hits = %d, want 1", calls)
	}
	// Refresh the outer cache through the inner cache's validated ECS hit.
	c.activeMu.RLock()
	meta := c.activeMeta[k]
	c.activeMu.RUnlock()
	if meta == nil || meta.task == nil {
		t.Fatal("missing nested cache refresh metadata")
	}
	replay := replayContextForTest(t, meta)
	next := meta.next.Fork()
	c.runLazyUpdateTask(&lazyTask{k: k, expected: stored, qCtx: replay, nextBase: next, next: next.Fork(), epoch: c.refreshEpoch.Load(), flight: refreshFlightKey{k: k, generation: stored.generation}})
	updated, _, ok := c.backend.Get(k)
	if !ok || updated == stored || !updated.forwardedECS || calls != 1 {
		t.Fatal("nested legacy cache did not accept inner ECS metadata during lazy refresh")
	}
	c.activeMu.RLock()
	meta = c.activeMeta[k]
	c.activeMu.RUnlock()
	if meta == nil || meta.task == nil {
		t.Fatal("missing active refresh after lazy refresh")
	}
	refreshCtx, ok := queryContextFromKey(k)
	if !ok {
		t.Fatal("could not rebuild nested refresh query")
	}
	snapshot, err := refreshCtx.SnapshotForReplay()
	if err != nil {
		t.Fatal(err)
	}
	c.runActiveRefreshTask(&activeRefreshWork{task: meta.task, replay: snapshot, qCtx: refreshCtx, nextBase: meta.next, next: meta.next.Fork(), expected: updated, epoch: c.refreshEpoch.Load(), activityEpoch: updated.activityState().refreshEpoch(), flight: refreshFlightKey{k: k, generation: updated.generation}})
	if v, _, ok := c.backend.Get(k); !ok || v == updated || !v.forwardedECS || calls != 1 {
		t.Fatal("nested legacy cache did not accept inner ECS metadata during active refresh")
	}

	buf := new(bytes.Buffer)
	if _, err := c.writeDump(buf); err != nil {
		t.Fatal(err)
	}
	restored := newCacheForTest(t, &Args{Size: 32, EnableECS: true}, opts)
	defer restored.Close()
	if _, err := restored.readDump(buf); err != nil {
		t.Fatal(err)
	}
	run(restored)
	if calls != 1 {
		t.Fatalf("dump-restored cache hit called resolver: calls=%d", calls)
	}
}

func TestLegacyEnableECSCacheAndActiveRefreshKeepInputsSeparate(t *testing.T) {
	const client = "192.0.2.1"
	fullClient := &dns.EDNS0_SUBNET{
		Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 32, Address: net.ParseIP(client).To4(),
	}
	plugins := map[string]any{}
	m := coremain.NewTestMosdnsWithPlugins(plugins)
	legacy, err := ecs_handler.Init(coremain.NewBP("legacy", m), &ecs_handler.Args{Forward: true})
	if err != nil {
		t.Fatal(err)
	}
	if m.ForwardECSPolicy() != nil {
		t.Fatal("legacy-only ECS unexpectedly enabled a forward policy")
	}
	plugins["legacy"] = legacy
	low, high := net.ParseIP("192.0.2.10").To4(), net.ParseIP("192.0.2.20").To4()
	calls := 0
	resolver := sequence.ExecutableFunc(func(_ context.Context, qc *query_context.Context) error {
		calls++
		option, _ := ecs.SingleOption(qc.QOpt())
		ip := low
		if option != nil {
			ip = high
		}
		qc.SetResponse(testAResponse(t, qc.Q(), net.IP(ip).String(), 120))
		return nil
	})
	plugins["resolver"] = resolver
	c := newDormantActiveCache(t, &Args{Size: 2 * shardCount, EnableECS: true}, Opts{BQ: sequence.NewBQ(m, m.Logger())})
	defer c.Close()
	plugins["cache"] = c
	flow, err := sequence.NewSequence(coremain.NewBP("legacy-ecs", m), []sequence.RuleArgs{{Exec: "$cache"}, {Exec: "$legacy"}, {Exec: "$resolver"}})
	if err != nil {
		t.Fatal(err)
	}
	run := func(explicit bool) *query_context.Context {
		t.Helper()
		var prefix *dns.EDNS0_SUBNET
		if explicit {
			prefix = fullClient
		}
		qc := forwardECSClientQuery(client, prefix)
		if err := flow.Exec(context.Background(), qc); err != nil {
			t.Fatal(err)
		}
		return qc
	}
	answerIP := func(qc *query_context.Context) net.IP {
		t.Helper()
		if qc.R() == nil || len(qc.R().Answer) != 1 {
			t.Fatal("missing cached answer")
		}
		return qc.R().Answer[0].(*dns.A).A
	}

	if qc := run(false); calls != 1 || !answerIP(qc).Equal(low) {
		t.Fatalf("plain client miss: calls=%d answer=%v", calls, answerIP(qc))
	}
	if qc := run(true); calls != 2 || !answerIP(qc).Equal(high) {
		t.Fatalf("explicit ECS reused the plain client entry: calls=%d answer=%v", calls, answerIP(qc))
	}
	if qc := run(false); calls != 2 || !answerIP(qc).Equal(low) {
		t.Fatalf("plain client cache hit: calls=%d answer=%v", calls, answerIP(qc))
	}
	if qc := run(true); calls != 2 || !answerIP(qc).Equal(high) {
		t.Fatalf("explicit ECS cache hit: calls=%d answer=%v", calls, answerIP(qc))
	}

	for _, tc := range []struct {
		name     string
		explicit bool
		want     net.IP
	}{
		{name: "source address fallback", want: low},
		{name: "explicit client ECS", explicit: true, want: high},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var prefix *dns.EDNS0_SUBNET
			if tc.explicit {
				prefix = fullClient
			}
			k := legacyEnableECSKey(t, forwardECSClientQuery(client, prefix), c.forwardPolicy())
			stored, _, ok := c.backend.Get(k)
			if !ok {
				t.Fatal("cache entry missing before active refresh")
			}
			c.activeMu.RLock()
			meta := c.activeMeta[k]
			c.activeMu.RUnlock()
			if meta == nil || meta.task == nil {
				t.Fatal("cache entry has no active refresh task")
			}
			restored, ok := queryContextFromKey(k)
			if !ok || !c.replayMatchesKey(k, restored) {
				t.Fatal("active refresh could not reconstruct the original ECS inputs")
			}
			replay, err := restored.SnapshotForReplay()
			if err != nil {
				t.Fatal(err)
			}
			before := calls
			c.runActiveRefreshTask(&activeRefreshWork{
				task: meta.task, replay: replay, qCtx: restored,
				nextBase: meta.next, next: meta.next.Fork(), expected: stored,
				epoch: c.refreshEpoch.Load(), activityEpoch: stored.activityState().refreshEpoch(),
				flight: refreshFlightKey{k: k, generation: stored.generation},
			})
			if calls != before+1 {
				t.Fatalf("active refresh queries = %d, want %d", calls-before, 1)
			}
			current, _, ok := c.backend.Get(k)
			if !ok || current == stored {
				t.Fatal("active refresh did not install a fresh cache entry")
			}
			msg := new(dns.Msg)
			if err := msg.Unpack(current.resp); err != nil {
				t.Fatal(err)
			}
			if len(msg.Answer) != 1 || !msg.Answer[0].(*dns.A).A.Equal(tc.want) {
				t.Fatalf("active refresh answer = %v, want %v", msg.Answer, tc.want)
			}
		})
	}
}

func TestLegacyEnableECSConfigChangeRejectsDump(t *testing.T) {
	oldArgs := ecs.Args{Preset: "203.0.113.1"}
	newCache := func(cfg ecs.Args, independent bool) *Cache {
		m := coremain.NewTestMosdnsWithPlugins(nil)
		m.RegisterECSHandler("legacy", cfg)
		if independent {
			m.RegisterForwardECS("resolver", []coremain.UpstreamOverrideConfig{{Enabled: true, ECS: &cfg}})
		}
		c := newCacheForTest(t, &Args{Size: 32, EnableECS: true}, Opts{BQ: sequence.NewBQ(m, m.Logger())})
		t.Cleanup(func() { c.Close() })
		return c
	}
	c := newCache(oldArgs, false)
	qc := forwardECSQuery("192.0.2.1", "")
	k := legacyEnableECSKey(t, qc, c.forwardPolicy())
	// Many upstreams do not echo ECS. The policy must still identify the
	// preset used to obtain these otherwise indistinguishable response bytes.
	handler, err := ecs.NewHandler(oldArgs)
	if err != nil {
		t.Fatal(err)
	}
	option, _ := handler.Select(qc.QOpt(), qc.ClientOpt(), dns.ClassINET, qc.ServerMeta.ClientAddr)
	qc.QOpt().Option = append(qc.QOpt().Option, option)
	qc.SetResponse(testAResponse(t, qc.Q(), "192.0.2.9", 120))
	p, ok := c.prepareCacheEntryForKey(k, qc, false)
	if !ok || !c.commitPrepared(k, nil, c.refreshEpoch.Load(), p) {
		t.Fatal("could not cache legacy preset response")
	}
	var dump bytes.Buffer
	if _, err := c.writeDump(&dump); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name        string
		cfg         ecs.Args
		independent bool
		want        bool
	}{
		{"same settings", oldArgs, false, true},
		{"new preset", ecs.Args{Preset: "198.51.100.1"}, false, false},
		{"new mask", ecs.Args{Preset: oldArgs.Preset, Mask4: 25}, false, false},
		{"forward client ECS", ecs.Args{Preset: oldArgs.Preset, Forward: true}, false, false},
		{"send client IP", ecs.Args{Send: true}, false, false},
		{"no legacy handler", ecs.Args{}, false, false},
		{"mixed independent ECS", oldArgs, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			restored := newCache(tc.cfg, tc.independent)
			if _, err := restored.readDump(bytes.NewReader(dump.Bytes())); err != nil {
				t.Fatal(err)
			}
			_, _, present := restored.backend.Get(k)
			q, valid := queryContextFromKey(k)
			if !valid || present != tc.want || restored.replayMatchesKey(k, q) != tc.want {
				t.Fatalf("old key retained=%v, expected=%v", present, tc.want)
			}
		})
	}
	// The already tagged v1 key omitted source identity for queries carrying
	// ECS. Do not use it after the key semantics change.
	_, suffix, _ := keyECSParts(legacyEnableECSKey(t, forwardECSQuery("192.0.2.1", "")))
	current := legacyEnableECSKey(t, forwardECSQuery("192.0.2.1", ""))
	oldTagged := key(string(current[:len(current)-len(suffix)]) + "mosdns-legacyecs" + suffix[16:])
	if (&Cache{args: &Args{EnableECS: true}}).currentForwardECSKey(oldTagged) {
		t.Fatal("obsolete legacy namespace was accepted")
	}
}

func TestLegacyEnableECSRetainsSourceWithExistingQueryECS(t *testing.T) {
	const first = "2001:db8::1"
	const second = "2001:db8::2"
	plugins := map[string]any{}
	m := coremain.NewTestMosdnsWithPlugins(plugins)
	legacy, err := ecs_handler.Init(coremain.NewBP("legacy", m), &ecs.Args{Preset: "203.0.113.1"})
	if err != nil {
		t.Fatal(err)
	}
	plugins["legacy"] = legacy
	calls := 0
	wantIP := func(addr string) string {
		if addr == first {
			return "192.0.2.1"
		}
		return "192.0.2.2"
	}
	plugins["resolver"] = sequence.ExecutableFunc(func(_ context.Context, qc *query_context.Context) error {
		calls++
		addr := qc.ServerMeta.ClientAddr.String()
		option, valid := ecs.SingleOption(qc.QOpt())
		if (addr != first && addr != second) || !valid || option == nil {
			return fmt.Errorf("refresh lost query ECS or original address: %s, %v", addr, option)
		}
		qc.SetResponse(testAResponse(t, qc.Q(), wantIP(addr), 120))
		return nil
	})
	opts := Opts{BQ: sequence.NewBQ(m, m.Logger())}
	c := newDormantActiveCache(t, &Args{Size: 2 * shardCount, EnableECS: true}, opts)
	defer c.Close()
	plugins["cache"] = c
	flow, err := sequence.NewSequence(coremain.NewBP("source-ecs", m), []sequence.RuleArgs{{Exec: []any{"$legacy", "$cache", "$resolver"}}})
	if err != nil {
		t.Fatal(err)
	}
	keys := make(map[string]key)
	for _, addr := range []string{first, second, first, second} {
		qc := forwardECSQuery(addr, "")
		if err := flow.Exec(context.Background(), qc); err != nil {
			t.Fatal(err)
		}
		if qc.R() == nil || !qc.R().Answer[0].(*dns.A).A.Equal(net.ParseIP(wantIP(addr))) {
			t.Fatalf("existing query ECS crossed client addresses: %s", addr)
		}
		keys[addr] = legacyEnableECSKey(t, qc, c.forwardPolicy())
	}
	if calls != 2 || keys[first] == keys[second] {
		t.Fatalf("source isolation failed: calls=%d", calls)
	}
	var dump bytes.Buffer
	if _, err := c.writeDump(&dump); err != nil {
		t.Fatal(err)
	}
	restored := newDormantActiveCache(t, &Args{Size: 2 * shardCount, EnableECS: true}, opts)
	defer restored.Close()
	if _, err := restored.readDump(&dump); err != nil {
		t.Fatal(err)
	}
	c.activeMu.RLock()
	meta := c.activeMeta[keys[first]]
	c.activeMu.RUnlock()
	if meta == nil {
		t.Fatal("missing original active refresh metadata")
	}
	if err := restored.BindContinuation(meta.next.Fork()); err != nil {
		t.Fatal(err)
	}
	for addr, k := range keys {
		restored.activeMu.RLock()
		meta := restored.activeMeta[k]
		restored.activeMu.RUnlock()
		qc := replayContextForTest(t, meta)
		if qc.ServerMeta.ClientAddr.String() != addr || !restored.replayMatchesKey(k, qc) {
			t.Fatalf("dump lost original source: %s", addr)
		}
		old, _, ok := restored.backend.Get(k)
		if !ok || meta.task == nil {
			t.Fatal("missing restored refresh task")
		}
		snapshot, err := qc.SnapshotForReplay()
		if err != nil {
			t.Fatal(err)
		}
		restored.runActiveRefreshTask(&activeRefreshWork{task: meta.task, replay: snapshot, qCtx: qc, nextBase: meta.next, next: meta.next.Fork(), expected: old, epoch: restored.refreshEpoch.Load(), activityEpoch: old.activityState().refreshEpoch(), flight: refreshFlightKey{k: k, generation: old.generation}})
		current, _, ok := restored.backend.Get(k)
		if !ok || current == old {
			t.Fatal("dump-restored active refresh did not commit")
		}
		msg := new(dns.Msg)
		if err := msg.Unpack(current.resp); err != nil || !msg.Answer[0].(*dns.A).A.Equal(net.ParseIP(wantIP(addr))) {
			t.Fatalf("refresh changed source-based answer: %s, %v", addr, err)
		}
	}
	if calls != 4 {
		t.Fatalf("active refresh calls=%d, want 4 total", calls)
	}
}

func TestPresetECSClientRoutingAndReplay(t *testing.T) {
	plugins := map[string]any{}
	m := coremain.NewTestMosdnsWithPlugins(plugins)
	configs := []ecs.Args{{Preset: "203.0.113.1"}, {Preset: "198.51.100.1"}}
	m.RegisterForwardECS("routing", []coremain.UpstreamOverrideConfig{{Enabled: true, ECS: &configs[0]}, {Enabled: true, ECS: &configs[1]}})
	calls := 0
	plugins["resolver"] = sequence.ExecutableFunc(func(_ context.Context, qc *query_context.Context) error {
		calls++
		i := 1
		if qc.ServerMeta.ClientAddr.String() == "192.0.2.1" {
			i = 0
		}
		h, err := ecs.NewHandler(configs[i])
		if err != nil {
			return err
		}
		o, _ := h.Select(qc.QOpt(), qc.ClientOpt(), dns.ClassINET, qc.ServerMeta.ClientAddr)
		sent := ecs.CopyOPT(qc.QOpt())
		sent.Option = append(sent.Option, o)
		r := testAResponse(t, qc.Q(), fmt.Sprintf("192.0.2.%d", 10+i), 120)
		r.Extra = append(r.Extra, ecs.CopyOPT(sent))
		qc.SetResponse(r)
		qc.SetForwardECS(sent, false)
		return nil
	})
	c := newDormantActiveCache(t, &Args{Size: 2 * shardCount}, Opts{BQ: sequence.NewBQ(m, m.Logger())})
	defer c.Close()
	plugins["cache"] = c
	flow, err := sequence.NewSequence(coremain.NewBP("route", m), []sequence.RuleArgs{{Exec: []any{"$cache", "$resolver"}}})
	if err != nil {
		t.Fatal(err)
	}
	for round := 0; round < 2; round++ {
		for i, addr := range []string{"192.0.2.1", "192.0.2.2"} {
			qc := forwardECSQuery(addr, "")
			k := policyKey(t, qc, c.forwardPolicy())
			if err := flow.Exec(context.Background(), qc); err != nil {
				t.Fatal(err)
			}
			if got := qc.R().Answer[0].(*dns.A).A.String(); got != fmt.Sprintf("192.0.2.%d", 10+i) {
				t.Fatalf("client %s got %s", addr, got)
			}
			restored, ok := queryContextFromKey(k)
			if !ok || restored.ServerMeta.ClientAddr.String() != addr || !c.replayMatchesKey(k, restored) {
				t.Fatal("preset route did not restore client identity")
			}
		}
	}
	if calls != 2 {
		t.Fatalf("resolver calls %d, want 2", calls)
	}
}

type directForwardForTest struct {
	policy *coremain.ForwardECSPolicy
	sequence.ExecutableFunc
}

func (f directForwardForTest) DirectECSPolicy() *coremain.ForwardECSPolicy { return f.policy }

func TestDirectForwardCacheOmitsUnrelatedGlobalECSInputs(t *testing.T) {
	plugins := map[string]any{}
	m := coremain.NewTestMosdnsWithPlugins(plugins)
	m.RegisterForwardECS("other", []coremain.UpstreamOverrideConfig{{Enabled: true, ECS: &ecs.Args{Send: true}}})
	direct := coremain.DirectForwardECSPolicy("plain", []coremain.UpstreamOverrideConfig{{Enabled: true, Addr: "192.0.2.53"}})
	calls := 0
	plugins["plain"] = directForwardForTest{policy: direct, ExecutableFunc: func(_ context.Context, qc *query_context.Context) error {
		calls++
		qc.SetResponse(testAResponse(t, qc.Q(), "192.0.2.3", 120))
		return nil
	}}
	c := newCacheForTest(t, &Args{Size: 2 * shardCount}, Opts{BQ: sequence.NewBQ(m, m.Logger())})
	defer c.Close()
	plugins["cache"] = c
	flow, err := sequence.NewSequence(coremain.NewBP("direct", m), []sequence.RuleArgs{{Exec: []any{"$cache", "$plain"}}})
	if err != nil {
		t.Fatal(err)
	}
	if p := c.forwardPolicy(); p != direct || p.UsesClientAddress() || p.UsesClientECS() {
		t.Fatal("unrelated ECS broadened direct cache key")
	}
	for _, addr := range []string{"192.0.2.1", "2001:db8::1"} {
		if err := flow.Exec(context.Background(), forwardECSQuery(addr, "")); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 1 {
		t.Fatalf("direct plain cache made %d resolver calls", calls)
	}
}

func TestNestedLegacyLocalECSMetadata(t *testing.T) {
	for _, cfg := range []ecs.Args{{Preset: "203.0.113.1"}, {Send: true, Mask4: 25}} {
		for _, mixed := range []bool{false, true} {
			for _, echo := range []bool{false, true} {
				t.Run(fmt.Sprintf("send=%v/mixed=%v/echo=%v", cfg.Send, mixed, echo), func(t *testing.T) {
					plugins := map[string]any{}
					m := coremain.NewTestMosdnsWithPlugins(plugins)
					legacy, err := ecs_handler.Init(coremain.NewBP("legacy", m), &cfg)
					if err != nil {
						t.Fatal(err)
					}
					plugins["legacy"] = legacy
					if mixed {
						m.RegisterForwardECS("other", []coremain.UpstreamOverrideConfig{{Enabled: true, ECS: &ecs.Args{Send: true}}})
					}
					opts := Opts{BQ: sequence.NewBQ(m, m.Logger())}
					inner := newCacheForTest(t, &Args{Size: 512, EnableECS: true}, opts)
					defer inner.Close()
					outer := newDormantActiveCache(t, &Args{Size: 512, EnableECS: true, LazyCacheTTL: 600}, opts)
					defer outer.Close()
					plugins["inner"], plugins["outer"] = inner, outer
					calls := 0
					plugins["resolver"] = sequence.ExecutableFunc(func(_ context.Context, qc *query_context.Context) error {
						calls++
						r := testAResponse(t, qc.Q(), "192.0.2.9", 120)
						if echo {
							r.Extra = append(r.Extra, ecs.CopyOPT(qc.QOpt()))
						}
						qc.SetResponse(r)
						return nil
					})
					warm, err := sequence.NewSequence(coremain.NewBP("warm", m), []sequence.RuleArgs{{Exec: []any{"$inner", "$legacy", "$resolver"}}})
					if err != nil {
						t.Fatal(err)
					}
					flow, err := sequence.NewSequence(coremain.NewBP("outer", m), []sequence.RuleArgs{{Exec: []any{"$outer", "$inner", "$legacy", "$resolver"}}})
					if err != nil {
						t.Fatal(err)
					}
					qc := forwardECSQuery("192.0.2.1", "")
					k := legacyEnableECSKey(t, qc, inner.forwardPolicy())
					if err := warm.Exec(context.Background(), qc); err != nil {
						t.Fatal(err)
					}
					if err := flow.Exec(context.Background(), forwardECSQuery("192.0.2.1", "")); err != nil {
						t.Fatal(err)
					}
					old, _, ok := outer.backend.Get(k)
					if !ok || old.sentECS == nil || old.forwardedECS || calls != 1 {
						t.Fatal("outer cache failed to store inner local ECS")
					}
					outer.activeMu.RLock()
					meta := outer.activeMeta[k]
					outer.activeMu.RUnlock()
					replay := replayContextForTest(t, meta)
					next := meta.next.Fork()
					outer.runLazyUpdateTask(&lazyTask{k: k, expected: old, qCtx: replay, nextBase: next, next: next.Fork(), epoch: outer.refreshEpoch.Load(), flight: refreshFlightKey{k: k, generation: old.generation}})
					v, _, ok := outer.backend.Get(k)
					if !ok || v == old || v.sentECS == nil || calls != 1 {
						t.Fatal("nested local ECS lazy refresh failed")
					}
					outer.activeMu.RLock()
					meta = outer.activeMeta[k]
					outer.activeMu.RUnlock()
					if meta == nil || meta.task == nil {
						t.Fatal("missing active refresh after lazy refresh")
					}
					refreshCtx, ok := queryContextFromKey(k)
					if !ok {
						t.Fatal("missing replay context")
					}
					snapshot, err := refreshCtx.SnapshotForReplay()
					if err != nil {
						t.Fatal(err)
					}
					outer.runActiveRefreshTask(&activeRefreshWork{task: meta.task, replay: snapshot, qCtx: refreshCtx, nextBase: meta.next, next: meta.next.Fork(), expected: v, epoch: outer.refreshEpoch.Load(), activityEpoch: v.activityState().refreshEpoch(), flight: refreshFlightKey{k: k, generation: v.generation}})
					if refreshed, _, ok := outer.backend.Get(k); !ok || refreshed == v || refreshed.sentECS == nil || calls != 1 {
						t.Fatal("nested local ECS active refresh failed")
					}
					var dump bytes.Buffer
					if _, err := outer.writeDump(&dump); err != nil {
						t.Fatal(err)
					}
					entries, err := outer.decodeDump(&dump)
					if err != nil || len(entries) != 1 || entries[0].item.sentECS == nil {
						t.Fatal("local ECS dump lost actual sent prefix", err)
					}
				})
			}
		}
	}
}

func TestDumpRejectsMismatchedLegacyQueryECS(t *testing.T) {
	c := newCacheForTest(t, &Args{Size: 32}, Opts{})
	defer c.Close()
	qc := forwardECSQuery("192.0.2.1", "")
	qc.QOpt().Option = append(qc.QOpt().Option, &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.ParseIP("203.0.113.0")})
	k := testCacheKey(t, qc)
	r := testAResponse(t, qc.Q(), "192.0.2.9", 120)
	opt := ecs.CopyOPT(qc.QOpt())
	opt.Option[0].(*dns.EDNS0_SUBNET).Address = net.ParseIP("198.51.100.0")
	r.Extra = append(r.Extra, opt)
	wire, err := r.Pack()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	dump := encodeLegacyDumpEntry(t, &CachedEntry{Key: []byte(k), Msg: wire, CacheExpirationTime: now.Add(time.Hour).Unix(), MsgExpirationTime: now.Add(time.Hour).Unix(), MsgStoredTime: now.Unix()})
	if n, err := c.readDump(bytes.NewReader(dump)); err != nil || n != 0 {
		t.Fatalf("mismatched legacy ECS accepted: %d, %v", n, err)
	}
}

func TestCacheDumpAndLazyQueueMemoryBounds(t *testing.T) {
	// The configured entry count and processor count both bound lazy replay
	// contexts. A small cache should not allocate the full historical queue.
	c := newCacheForTest(t, &Args{Size: 32, DumpMaxBytes: 32}, Opts{})
	defer c.Close()
	if cap(c.lazyTaskChan) > 32 || cap(c.lazyQueueSlots) != cap(c.lazyTaskChan) {
		t.Fatal("lazy queue exceeds cache capacity")
	}
	qc := forwardECSQuery("192.0.2.1", "")
	qc.SetResponse(testAResponse(t, qc.Q(), "192.0.2.9", 120))
	k := testCacheKey(t, qc)
	p, ok := c.prepareCacheEntryForKey(k, qc, false)
	if !ok || !c.commitPrepared(k, nil, c.refreshEpoch.Load(), p) {
		t.Fatal("cache write failed")
	}
	var dump bytes.Buffer
	if _, err := c.writeDump(&dump); err == nil {
		t.Fatal("oversized dump write was accepted")
	}
	wire, err := qc.R().Pack()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	raw := encodeLegacyDumpEntry(t, &CachedEntry{Key: []byte(k), Msg: wire, CacheExpirationTime: now.Add(time.Hour).Unix(), MsgExpirationTime: now.Add(time.Hour).Unix(), MsgStoredTime: now.Unix()})
	if _, err := c.readDump(bytes.NewReader(raw)); err == nil {
		t.Fatal("oversized dump import was accepted")
	}
	c.dumpLoadMu.Lock()
	_, err = c.readDump(bytes.NewReader(raw))
	c.dumpLoadMu.Unlock()
	if err == nil {
		t.Fatal("concurrent dump staging was not rejected")
	}
}

func policyKey(t *testing.T, qc *query_context.Context, policy *coremain.ForwardECSPolicy) key {
	t.Helper()
	wire, pooled := getMsgKeyBytes(qc.Q(), qc, false, policy)
	if pooled == nil {
		t.Fatal("missing key")
	}
	defer keyBufferPool.Put(pooled)
	return key(string(wire))
}

func TestForwardECSCacheKeyReplay(t *testing.T) {
	policy := &coremain.ForwardECSPolicy{Digest: [16]byte{1}, Forward: true, Send: true}
	qc := forwardECSQuery("2001:db8:1234::1", "192.0.2.77")
	k := policyKey(t, qc, policy)
	if k == policyKey(t, forwardECSQuery("2001:db8:1234::2", "192.0.2.77"), policy) || k == policyKey(t, forwardECSQuery("2001:db8:1234::1", "198.51.100.77"), policy) {
		t.Fatal("different ECS inputs share key")
	}
	if k != policyKey(t, forwardECSQuery("2001:db8:1234::1", "192.0.2.88"), policy) {
		t.Fatal("same client subnet did not share key")
	}
	changed := *policy
	changed.Digest[0]++
	if k == policyKey(t, qc, &changed) || k == testCacheKey(t, qc) {
		t.Fatal("ECS policy did not namespace cache")
	}
	restored, ok := queryContextFromKey(k)
	if !ok || restored.ServerMeta.ClientAddr != qc.ServerMeta.ClientAddr || k != policyKey(t, restored, policy) {
		t.Fatal("dump replay changed ECS inputs")
	}
	if option, _ := ecs.SingleOption(restored.QOpt()); option != nil {
		t.Fatal("client ECS was incorrectly installed as query ECS")
	}
	snapshot, err := restored.SnapshotForReplay()
	if err != nil {
		t.Fatal(err)
	}
	replay, err := snapshot.ContextForReplay()
	if err != nil || policyKey(t, replay, policy) != k {
		t.Fatalf("active replay changed key: %v", err)
	}
}

func TestForwardECSCacheL1L2DumpAndValidation(t *testing.T) {
	calls := 0
	handler, _ := ecs.NewHandler(ecs.Args{Forward: true})
	upstream := sequence.ExecutableFunc(func(_ context.Context, qc *query_context.Context) error {
		calls++
		option, forwarded := handler.Select(qc.QOpt(), qc.ClientOpt(), qc.QQuestion().Qclass, qc.ServerMeta.ClientAddr)
		opt := dns.Copy(qc.QOpt()).(*dns.OPT)
		opt.Option = append(opt.Option, option)
		responseOpt := dns.Copy(opt).(*dns.OPT)
		responseOpt.Option[0].(*dns.EDNS0_SUBNET).SourceScope = 16
		r := testAResponse(t, qc.Q(), "192.0.2.1", 60)
		r.Extra = append(r.Extra, responseOpt)
		qc.SetResponse(r)
		qc.SetForwardECS(opt, forwarded)
		return nil
	})
	plugins := map[string]any{"upstream": upstream}
	m := coremain.NewTestMosdnsWithPlugins(plugins)
	m.RegisterForwardECS("upstream", []coremain.UpstreamOverrideConfig{{Tag: "one", Enabled: true, ECS: &ecs.Args{Forward: true}}})
	c := newCacheForTest(t, &Args{Size: 2 * shardCount}, Opts{BQ: sequence.NewBQ(m, m.Logger())})
	defer c.Close()
	plugins["cache"] = c
	flow, err := sequence.NewSequence(coremain.NewBP("test", m), []sequence.RuleArgs{{Exec: []any{"$cache", "$upstream"}}})
	if err != nil {
		t.Fatal(err)
	}
	run := func(prefix string) *query_context.Context {
		t.Helper()
		qc := forwardECSQuery("192.0.2.1", prefix)
		if err := flow.Exec(context.Background(), qc); err != nil {
			t.Fatal(err)
		}
		echoed, _ := ecs.SingleOption(qc.RespOpt())
		if echoed == nil || echoed.SourceScope != 16 || !ecs.ValidateResponse(qc.ClientOpt(), qc.RespOpt()) {
			t.Fatalf("missing cached ECS echo: %v", echoed)
		}
		return qc
	}
	first := run("198.51.100.1")
	firstEcho, _ := ecs.SingleOption(first.RespOpt())
	firstEcho.Address[0] ^= 0xff
	run("198.51.100.2") // same client subnet, L1 hit
	if calls != 1 {
		t.Fatalf("L1 miss: %d", calls)
	}
	k := policyKey(t, first, m.ForwardECSPolicy())
	stored, _, ok := c.backend.Get(k)
	if !ok {
		t.Fatal("L2 entry missing")
	}
	c.removeL1IfSource(k, stored)
	run("198.51.100.3")
	if calls != 1 {
		t.Fatalf("L2 miss: %d", calls)
	}
	run("203.0.113.1")
	if calls != 2 {
		t.Fatal("different client ECS reused response")
	}
	buf := new(bytes.Buffer)
	if n, err := c.writeDump(buf); err != nil || n != 2 {
		t.Fatalf("dump %d: %v", n, err)
	}
	entries, err := c.decodeDump(buf)
	if err != nil || len(entries) != 2 {
		t.Fatalf("restore: %v", err)
	}
	for _, entry := range entries {
		if !entry.item.addedECS || !entry.item.forwardedECS || entry.item.upstreamOpt == nil {
			t.Fatal("dump lost ECS metadata")
		}
	}
	// A response with a different source prefix is never cacheable, including
	// when the ECS was introduced only by the selected upstream.
	invalid := forwardECSQuery("192.0.2.1", "198.51.100.1")
	if err := upstream.Exec(context.Background(), invalid); err != nil {
		t.Fatal(err)
	}
	opt := dns.Copy(invalid.UpstreamOpt()).(*dns.OPT)
	opt.Option[0].(*dns.EDNS0_SUBNET).Address = net.ParseIP("203.0.113.0")
	invalid.SetUpstreamOpt(opt)
	if _, ok := c.prepareCacheEntry(invalid, false); ok {
		t.Fatal("invalid upstream ECS was cached")
	}
}

func TestForwardECSRefreshRestoresClientInputs(t *testing.T) {
	handler, err := ecs.NewHandler(ecs.Args{Send: true, Mask6: 56})
	if err != nil {
		t.Fatal(err)
	}
	client := "2001:db8:abcd::1234"
	plugins := map[string]any{}
	m := coremain.NewTestMosdnsWithPlugins(plugins)
	m.RegisterForwardECS("resolver", []coremain.UpstreamOverrideConfig{{Tag: "send", Enabled: true, ECS: &ecs.Args{Send: true, Mask6: 56}}})
	opts := Opts{BQ: sequence.NewBQ(m, m.Logger())}
	resolver := sequence.ExecutableFunc(func(_ context.Context, qc *query_context.Context) error {
		if qc.ServerMeta.ClientAddr.String() != client {
			return fmt.Errorf("lost original client address: %v", qc.ServerMeta.ClientAddr)
		}
		option, forwarded := handler.Select(qc.QOpt(), qc.ClientOpt(), qc.QQuestion().Qclass, qc.ServerMeta.ClientAddr)
		subnet, ok := option.(*dns.EDNS0_SUBNET)
		if !ok || forwarded || subnet.SourceNetmask != 56 {
			return fmt.Errorf("invalid send ECS: %v", option)
		}
		queryOpt := dns.Copy(qc.QOpt()).(*dns.OPT)
		queryOpt.Option = append(queryOpt.Option, subnet)
		r := testAResponse(t, qc.Q(), "192.0.2.3", 120)
		responseOpt := dns.Copy(queryOpt).(*dns.OPT)
		responseOpt.Option[0].(*dns.EDNS0_SUBNET).SourceScope = 48
		r.Extra = append(r.Extra, responseOpt)
		qc.SetResponse(r)
		qc.SetForwardECS(queryOpt, false)
		return nil
	})
	plugins["resolver"] = resolver
	c := newDormantActiveCache(t, &Args{Size: 32, LazyCacheTTL: 600}, opts)
	defer c.Close()
	plugins["cache"] = c
	flow, err := sequence.NewSequence(coremain.NewBP("forward-ecs-refresh", m), []sequence.RuleArgs{{Exec: "$cache"}, {Exec: "$resolver"}})
	if err != nil {
		t.Fatal(err)
	}
	qc := forwardECSQuery(client, "")
	k := policyKey(t, qc, m.ForwardECSPolicy())
	if err := flow.Exec(context.Background(), qc); err != nil {
		t.Fatal(err)
	}
	c.activeMu.RLock()
	meta := c.activeMeta[k]
	c.activeMu.RUnlock()
	replay := replayContextForTest(t, meta)
	if got := policyKey(t, replay, m.ForwardECSPolicy()); got != k {
		t.Fatal("foreground replay changed key")
	}
	next := meta.next.Fork()
	if err := next.ExecNext(context.Background(), replay); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.prepareCacheEntry(replay, false); !ok {
		t.Fatal("active refresh answer was not cacheable")
	}
	old, _, ok := c.backend.Get(k)
	if !ok {
		t.Fatal("missing original cache entry")
	}
	// Run the lazy refresh task with an independent request-only copy, as
	// doLazyUpdate does when it queues an expired hit.
	nextBase := meta.next.Fork()
	c.runLazyUpdateTask(&lazyTask{k: k, expected: old, qCtx: qc.CopyWithoutResponse(), nextBase: nextBase, next: nextBase.Fork(), epoch: c.refreshEpoch.Load(), flight: refreshFlightKey{k: k, generation: old.generation}})
	refreshed, _, ok := c.backend.Get(k)
	if !ok || refreshed == old || !refreshed.addedECS || refreshed.forwardedECS || !refreshed.expirationTime.After(time.Now()) {
		t.Fatal("lazy refresh failed to retain ECS under the original key")
	}
	buf := new(bytes.Buffer)
	if _, err := c.writeDump(buf); err != nil {
		t.Fatal(err)
	}
	restored := newDormantActiveCache(t, &Args{Size: 32, LazyCacheTTL: 600}, opts)
	defer restored.Close()
	if _, err := restored.readDump(buf); err != nil {
		t.Fatal(err)
	}
	if err := restored.BindContinuation(meta.next.Fork()); err != nil {
		t.Fatal(err)
	}
	restored.activeMu.RLock()
	restoredMeta := restored.activeMeta[k]
	restored.activeMu.RUnlock()
	restoredReplay := replayContextForTest(t, restoredMeta)
	restoredNext := restoredMeta.next.Fork()
	if err := restoredNext.ExecNext(context.Background(), restoredReplay); err != nil {
		t.Fatal(err)
	}
	if _, ok := restored.prepareCacheEntry(restoredReplay, false); !ok {
		t.Fatal("dump-restored active answer was not cacheable")
	}
}
