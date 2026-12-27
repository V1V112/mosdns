package udp_server

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/IrineSistiana/mosdns/v5/coremain"
	"github.com/IrineSistiana/mosdns/v5/pkg/ecs"
	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/IrineSistiana/mosdns/v5/pkg/server"
	"github.com/IrineSistiana/mosdns/v5/pkg/utils"
	"github.com/miekg/dns"
	"go.uber.org/zap"
)

func TestDecodeFastRefreshEventTelemetryCompatibility(t *testing.T) {
	q := new(dns.Msg)
	q.SetQuestion("kernel-telemetry.example.", dns.TypeA)
	wire, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	sample := make([]byte, fastRefreshEventV1Size)
	binary.LittleEndian.PutUint16(sample[4:6], uint16(len(wire)))
	copy(sample[8:12], netip.MustParseAddr("192.0.2.9").AsSlice())
	copy(sample[24:], wire)

	legacy, ok := decodeFastRefreshEvent(sample[:fastRefreshEventBaseSize])
	if !ok || legacy.meta.FastCacheHits != 1 || !legacy.meta.FromUDP {
		t.Fatalf("legacy event = %#v, ok=%v; want UDP metadata and one compatibility hit", legacy.meta, ok)
	}
	binary.LittleEndian.PutUint32(sample[fastRefreshEventMagicOffset:fastRefreshEventHitCountOffset], fastRefreshEventMagicV1)
	binary.LittleEndian.PutUint32(sample[fastRefreshEventHitCountOffset:fastRefreshEventLastHitNSOffset], 37)
	v1, ok := decodeFastRefreshEvent(sample)
	if !ok || v1.meta.FastCacheHits != 37 || !v1.meta.FromUDP {
		t.Fatalf("v1 event = %#v, ok=%v; want UDP metadata and 37 hits", v1.meta, ok)
	}
}

type testHandlerFunc func(context.Context, *dns.Msg, server.QueryMeta, func(*dns.Msg) (*[]byte, error)) *[]byte

func (f testHandlerFunc) Handle(
	ctx context.Context,
	q *dns.Msg,
	meta server.QueryMeta,
	pack func(*dns.Msg) (*[]byte, error),
) *[]byte {
	return f(ctx, q, meta, pack)
}

func testFastCacheResponse(t *testing.T, id uint16, name string, ttl uint32) ([]byte, *dns.Msg) {
	t.Helper()
	q := new(dns.Msg)
	q.Id = id
	q.SetQuestion(dns.Fqdn(name), dns.TypeA)
	r := new(dns.Msg)
	r.SetReply(q)
	rr, err := dns.NewRR(fmt.Sprintf("%s %d IN A 192.0.2.1", dns.Fqdn(name), ttl))
	if err != nil {
		t.Fatal(err)
	}
	r.Answer = []dns.RR{rr}
	w, err := r.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return w, q
}

func testFastCacheDeps(now time.Time) fastCacheDeps {
	return fastCacheDeps{
		loadKernelMap: func() (fastKernelMap, error) {
			return nil, fmt.Errorf("kernel map unavailable")
		},
		now:     func() time.Time { return now },
		bootNow: func() uint64 { return 1 },
	}
}

func TestNormalizeFastCacheArgs(t *testing.T) {
	legacy, err := normalizeFastCacheArgs(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !legacy.legacy || !legacy.kernel || legacy.userspace || legacy.userspaceSize != legacyFastCacheSize {
		t.Fatalf("unexpected legacy mode: %#v", legacy)
	}

	tests := []struct {
		name      string
		args      FastCacheArgs
		kernel    bool
		userspace bool
		size      int
	}{
		{name: "off", args: FastCacheArgs{Mode: "off"}},
		{name: "kernel", args: FastCacheArgs{Mode: " Kernel "}, kernel: true},
		{name: "userspace default", args: FastCacheArgs{Mode: "userspace"}, userspace: true, size: defaultFastCacheSize},
		{name: "userspace sized", args: FastCacheArgs{Mode: "userspace", Size: 1024}, userspace: true, size: 1024},
		{name: "both", args: FastCacheArgs{Mode: "both", Size: 8}, kernel: true, userspace: true, size: 8},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := normalizeFastCacheArgs(&tc.args)
			if err != nil {
				t.Fatal(err)
			}
			if got.kernel != tc.kernel || got.userspace != tc.userspace || got.userspaceSize != tc.size {
				t.Fatalf("resolved mode = %#v", got)
			}
		})
	}
}

func TestFastCacheArgsValidation(t *testing.T) {
	invalid := []FastCacheArgs{
		{},
		{Mode: "invalid"},
		{Mode: "kernel", Size: 1024},
		{Mode: "off", Size: 4},
		{Mode: "userspace", Size: 3},
		{Mode: "userspace", Size: 12},
		{Mode: "userspace", Size: maxFastCacheSize + 1},
	}
	for _, args := range invalid {
		if _, err := normalizeFastCacheArgs(&args); err == nil {
			t.Fatalf("expected error for %#v", args)
		}
	}
}

func TestFastCacheArgsWeakDecode(t *testing.T) {
	var args Args
	raw := map[string]any{
		"entry":      "main",
		"listen":     ":5354",
		"fast_accel": true,
		"fast_cache": map[string]any{
			"mode": "userspace",
			"size": 1024,
		},
	}
	if err := utils.WeakDecode(raw, &args); err != nil {
		t.Fatal(err)
	}
	mode, err := args.init()
	if err != nil {
		t.Fatal(err)
	}
	if !args.FastAccel || !mode.userspace || mode.userspaceSize != 1024 {
		t.Fatalf("unexpected decoded mode: %#v", mode)
	}

	var bad Args
	raw["fast_cache"].(map[string]any)["unknown"] = true
	if err := utils.WeakDecode(raw, &bad); err == nil {
		t.Fatal("unknown nested fast_cache field was accepted")
	}
}

func TestFastAccelSelection(t *testing.T) {
	tests := []struct {
		name string
		regs []*fastAccelRegistration
		want []bool
	}{
		{
			name: "port 53 fallback",
			regs: []*fastAccelRegistration{{port: 53}, {port: 5354}},
			want: []bool{true, false},
		},
		{
			name: "explicit non-53 wins",
			regs: []*fastAccelRegistration{{port: 53}, {port: 5354, explicit: true}},
			want: []bool{false, true},
		},
		{
			name: "multiple explicit landings",
			regs: []*fastAccelRegistration{{port: 53, explicit: true}, {port: 5354, explicit: true}},
			want: []bool{true, true},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			selected, _, _ := applyFastAccelSelection(tc.regs)
			wantSelected := 0
			for _, want := range tc.want {
				if want {
					wantSelected++
				}
			}
			if selected != wantSelected {
				t.Fatalf("selected servers = %d, want %d", selected, wantSelected)
			}
			for i, r := range tc.regs {
				if got := r.enabled.Load(); got != tc.want[i] {
					t.Fatalf("server %d enabled = %v, want %v", i, got, tc.want[i])
				}
			}
		})
	}
}

func TestFastCacheModeResources(t *testing.T) {
	now := time.Unix(1000, 0)
	for _, tc := range []struct {
		name     string
		mode     resolvedFastCacheMode
		capacity int
	}{
		{name: "off", mode: resolvedFastCacheMode{}},
		{name: "kernel", mode: resolvedFastCacheMode{kernel: true}},
		{name: "userspace", mode: resolvedFastCacheMode{userspace: true, userspaceSize: 8}, capacity: 8},
		{name: "both", mode: resolvedFastCacheMode{kernel: true, userspace: true, userspaceSize: 16}, capacity: 16},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fc, err := newFastCacheWithDeps(tc.mode, zap.NewNop(), testFastCacheDeps(now))
			if err != nil {
				t.Fatal(err)
			}
			defer fc.Close()
			if got := fc.localCapacity(); got != tc.capacity {
				t.Fatalf("local capacity = %d, want %d", got, tc.capacity)
			}
		})
	}
}

func TestFastCacheDefersLargeUserspaceTable(t *testing.T) {
	fc, err := newFastCacheWithDeps(resolvedFastCacheMode{userspace: true, userspaceSize: legacyFastCacheSize, deferUserspace: true}, zap.NewNop(), testFastCacheDeps(time.Unix(1000, 0)))
	if err != nil {
		t.Fatal(err)
	}
	defer fc.Close()
	if fc.localCapacity() != 0 {
		t.Fatal("question-only table allocated before ECS policy is known")
	}
}

func TestFastCacheStoreCopiesAndChecksQuestion(t *testing.T) {
	now := time.Unix(1000, 0)
	fc, err := newFastCacheWithDeps(
		resolvedFastCacheMode{userspace: true, userspaceSize: 8},
		zap.NewNop(),
		testFastCacheDeps(now),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer fc.Close()

	wire, _ := testFastCacheResponse(t, 1, "Example.COM.", 60)
	original := append([]byte(nil), wire...)
	fc.store(wire, false, 0)
	for i := range wire {
		wire[i] = 0
	}

	query := new(dns.Msg)
	query.SetQuestion("eXAMPLE.com.", dns.TypeA)
	queryWire, err := query.Pack()
	if err != nil {
		t.Fatal(err)
	}
	question, ok := fastQuestionWire(queryWire)
	if !ok {
		t.Fatal("failed to parse test question")
	}
	item := fc.lookupLocal(calcFNV1a(question), question)
	if item == nil {
		t.Fatal("case-insensitive question did not hit")
	}
	if len(item.resp) != len(original) || item.resp[0] != original[0] || item.resp[1] != original[1] {
		t.Fatal("stored response aliases the caller payload")
	}
	var cached dns.Msg
	if err := cached.Unpack(item.resp); err != nil {
		t.Fatal(err)
	}
	if len(cached.Answer) != 1 || cached.Answer[0].Header().Ttl != fastCacheClientTTL {
		t.Fatalf("cached answer TTL was not baked to %d", fastCacheClientTTL)
	}

	other := new(dns.Msg)
	other.SetQuestion("other.example.", dns.TypeA)
	otherWire, _ := other.Pack()
	otherQuestion, _ := fastQuestionWire(otherWire)
	if got := fc.lookupLocal(item.hash, otherQuestion); got != nil {
		t.Fatal("hash-only collision returned a response for a different question")
	}
}

func TestFastHandlerPayloadOwnership(t *testing.T) {
	now := time.Unix(1000, 0)
	fc, err := newFastCacheWithDeps(
		resolvedFastCacheMode{userspace: true, userspaceSize: 8},
		zap.NewNop(),
		testFastCacheDeps(now),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer fc.Close()

	wire, q := testFastCacheResponse(t, 1, "ownership.example.", 60)
	payload := append([]byte(nil), wire...)
	next := testHandlerFunc(func(context.Context, *dns.Msg, server.QueryMeta, func(*dns.Msg) (*[]byte, error)) *[]byte {
		return &payload
	})
	var releases atomic.Int32
	h := &fastHandler{
		next: next,
		fc:   fc,
		releasePayload: func(*[]byte) {
			releases.Add(1)
		},
	}

	if got := h.Handle(context.Background(), q, server.QueryMeta{}, nil); got != &payload {
		t.Fatal("normal response ownership was not returned to ServeUDP")
	}
	if releases.Load() != 0 {
		t.Fatal("normal response was released by the wrapper")
	}
	if got := h.Handle(context.Background(), q, server.QueryMeta{PreFastFlags: asyncRefreshMark}, nil); got != nil {
		t.Fatal("async refresh returned a client response")
	}
	if releases.Load() != 1 {
		t.Fatalf("async response release count = %d, want 1", releases.Load())
	}
}

func TestECSBypassesQuestionOnlyFastCache(t *testing.T) {
	for _, tc := range []struct {
		name     string
		register func(*coremain.Mosdns)
	}{
		{"upstream ECS", func(m *coremain.Mosdns) {
			m.RegisterForwardECS("resolver", []coremain.UpstreamOverrideConfig{{Enabled: true, ECS: &ecs.Args{Send: true}}})
		}},
		{"legacy handler", func(m *coremain.Mosdns) { m.RegisterECSHandler("legacy", ecs.Args{Send: true}) }},
		{"legacy forwarder", func(m *coremain.Mosdns) { m.RegisterECSForwarder() }},
		{"enable_ecs cache", func(m *coremain.Mosdns) { m.RegisterECSCache() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := coremain.NewTestMosdnsWithPlugins(nil)
			tc.register(m)
			testECSBypassesQuestionOnlyFastCache(t, m)
		})
	}
}

func testECSBypassesQuestionOnlyFastCache(t *testing.T, m *coremain.Mosdns) {
	t.Helper()
	kernel := &fastCache{kernelEnabled: true}
	kernel.setKernelActive(true)
	_, _, selectedKernel := applyFastAccelSelection([]*fastAccelRegistration{{manager: m, fc: kernel, port: 53}})
	if selectedKernel != 0 || kernel.kernelActive.Load() {
		t.Fatal("ECS left question-only kernel cache enabled")
	}
	fc, err := newFastCacheWithDeps(resolvedFastCacheMode{userspace: true, userspaceSize: 8}, zap.NewNop(), testFastCacheDeps(time.Unix(1000, 0)))
	if err != nil {
		t.Fatal(err)
	}
	defer fc.Close()
	response, q := testFastCacheResponse(t, 1, "ecs-fast-cache.example.", 60)
	fc.store(response, false, 0)
	query, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	bypass := buildFastBypass(coremain.NewBP("test", m), fc, nil, true, false, nil)
	if action, _, _, _, _ := bypass(len(query), query, netip.MustParseAddrPort("192.0.2.1:53000")); action != server.FastActionContinue {
		t.Fatal("ECS query was answered by a pre-existing question-only entry")
	}
	newResponse, newQuery := testFastCacheResponse(t, 2, "ecs-fast-cache-new.example.", 60)
	h := &fastHandler{manager: m, fc: fc, explicitUserspace: true, next: testHandlerFunc(func(context.Context, *dns.Msg, server.QueryMeta, func(*dns.Msg) (*[]byte, error)) *[]byte {
		return &newResponse
	})}
	if h.Handle(context.Background(), newQuery, server.QueryMeta{}, nil) != &newResponse {
		t.Fatal("response was not returned")
	}
	question, _ := fastQuestionWire(newResponse)
	if fc.lookupLocal(calcFNV1a(question), question) != nil {
		t.Fatal("ECS response was inserted into the question-only cache")
	}
}

func TestExplicitUserspaceDoesNotEnableSwitchPolicy(t *testing.T) {
	now := time.Unix(1000, 0)
	fc, err := newFastCacheWithDeps(
		resolvedFastCacheMode{userspace: true, userspaceSize: 8},
		zap.NewNop(),
		testFastCacheDeps(now),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer fc.Close()

	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	oldMarks := query_context.GlobalSwitchMask.Load()
	query_context.GlobalSwitchMask.Store(1 << 36)
	defer query_context.GlobalSwitchMask.Store(oldMarks)

	q := new(dns.Msg)
	q.SetQuestion("policy.example.", dns.TypeSOA)
	wire, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	original := append([]byte(nil), wire...)
	bypass := buildFastBypass(
		coremain.NewBP("test", coremain.NewTestMosdnsWithPlugins(map[string]any{})),
		fc,
		conn,
		true,
		false,
		nil,
	)
	action, _, marks, dset, _ := bypass(len(wire), wire, netip.MustParseAddrPort("127.0.0.1:53000"))
	if action != server.FastActionContinue || marks != 0 || dset != "" {
		t.Fatalf("unexpected policy result without switch15: action=%d marks=%x dset=%q", action, marks, dset)
	}
	if !bytes.Equal(wire, original) {
		t.Fatal("explicit userspace mode applied switch policy and rewrote the query")
	}
}

func TestUserspaceFastCacheAggregatesHitsAcrossRefreshReplacement(t *testing.T) {
	now := time.Unix(1000, 0)
	deps := testFastCacheDeps(now)
	deps.now = func() time.Time { return now }
	fc, err := newFastCacheWithDeps(
		resolvedFastCacheMode{userspace: true, userspaceSize: 8},
		zap.NewNop(),
		deps,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer fc.Close()

	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	bypass := buildFastBypass(
		coremain.NewBP("test", coremain.NewTestMosdnsWithPlugins(map[string]any{})),
		fc,
		conn,
		true,
		false,
		nil,
	)
	query := func() (int, uint32) {
		q := new(dns.Msg)
		q.SetQuestion("aggregate.example.", dns.TypeA)
		wire, packErr := q.Pack()
		if packErr != nil {
			t.Fatal(packErr)
		}
		action, _, _, _, hits := bypass(
			len(wire), wire, netip.MustParseAddrPort("127.0.0.1:53001"),
		)
		return action, hits
	}

	response, _ := testFastCacheResponse(t, 1, "aggregate.example.", 60)
	fc.store(response, false, 0)
	for i := 0; i < 3; i++ {
		if action, hits := query(); action != server.FastActionReply || hits != 0 {
			t.Fatalf("fresh hit %d returned action=%d hits=%d", i, action, hits)
		}
	}
	now = now.Add(6 * time.Second)
	if action, hits := query(); action != server.FastActionContinue || hits != 4 {
		t.Fatalf("first refresh sample action=%d hits=%d, want continue/4", action, hits)
	}

	updated, _ := testFastCacheResponse(t, 2, "aggregate.example.", 60)
	fc.store(updated, true, 0)
	for i := 0; i < 2; i++ {
		if action, _ := query(); action != server.FastActionReply {
			t.Fatalf("post-refresh hit %d returned action=%d", i, action)
		}
	}
	now = now.Add(6 * time.Second)
	if action, hits := query(); action != server.FastActionContinue || hits != 3 {
		t.Fatalf("replacement sample action=%d hits=%d, want continue/3", action, hits)
	}
}

func TestStoreLocalConcurrentSameQuestionUsesOneWay(t *testing.T) {
	wire, _ := testFastCacheResponse(t, 1, "concurrent-store.example.", 60)
	question, ok := fastQuestionWire(wire)
	if !ok {
		t.Fatal("test response has no fast-cache question")
	}
	hash := calcFNV1a(question)

	table, err := newFastCacheTable(fastCacheAssoc)
	if err != nil {
		t.Fatal(err)
	}
	const writers = 64
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(writers)
	for range writers {
		go func() {
			defer wg.Done()
			<-start
			table.store(&fastCacheItem{
				hash: hash, question: question, resp: wire, expire: 100,
			}, 1, false)
		}()
	}
	close(start)
	wg.Wait()

	group := &table.groups[uint64(hash)&table.mask]
	matches := 0
	var shared *fastCacheActivity
	for i := 0; i < fastCacheAssoc; i++ {
		stored := group[i].Load()
		if stored != nil && stored.hash == hash && equalFastQuestion(stored.question, question) {
			matches++
			shared = stored.activity
		}
	}
	if matches != 1 || shared == nil {
		t.Fatalf("same question occupied %d ways, activity=%p; want one shared way", matches, shared)
	}

	// A later generation must inherit the exact accumulator rather than split
	// activity while concurrent refills race.
	start = make(chan struct{})
	wg.Add(writers)
	for range writers {
		go func() {
			defer wg.Done()
			<-start
			table.store(&fastCacheItem{
				hash: hash, question: question, resp: wire, expire: 200,
			}, 2, false)
		}()
	}
	close(start)
	wg.Wait()
	matches = 0
	for i := 0; i < fastCacheAssoc; i++ {
		stored := group[i].Load()
		if stored != nil && stored.hash == hash && equalFastQuestion(stored.question, question) {
			matches++
			if stored.activity != shared {
				t.Fatalf("replacement changed activity pointer: got=%p want=%p", stored.activity, shared)
			}
		}
	}
	if matches != 1 {
		t.Fatalf("replacement occupied %d ways, want one", matches)
	}
}

func TestPriorityUserspaceWriteWaitsPastOrdinaryGuardBudget(t *testing.T) {
	var guard atomic.Uint32
	guard.Store(1)

	ordinaryYields := 0
	if acquireFastCacheWriteGuardWithYield(&guard, false, func() { ordinaryYields++ }) {
		t.Fatal("ordinary write unexpectedly acquired a continuously held guard")
	}
	if ordinaryYields != fastCacheWriteGuardAttempts/8 {
		t.Fatalf("ordinary write yielded %d times, want %d", ordinaryYields, fastCacheWriteGuardAttempts/8)
	}

	// Release only after five yields (40 failed CAS attempts), beyond the
	// ordinary 32-attempt budget. This is synchronous and deterministic: a
	// priority acquisition can succeed only if it continues waiting.
	priorityYields := 0
	if !acquireFastCacheWriteGuardWithYield(&guard, true, func() {
		priorityYields++
		if priorityYields == 5 {
			guard.Store(0)
		}
	}) {
		t.Fatal("priority write gave up before the held guard was released")
	}
	defer guard.Store(0)
	if priorityYields != 5 {
		t.Fatalf("priority write yielded %d times, want 5", priorityYields)
	}
}

type fakeFastKernelMap struct {
	updates chan fastKernelUpdate
	closed  atomic.Bool
	clears  atomic.Uint32
}

func (m *fakeFastKernelMap) Clear() error {
	m.clears.Add(1)
	return nil
}

func (m *fakeFastKernelMap) Put(key, value any) error {
	u := fastKernelUpdate{
		hash:  *key.(*uint32),
		value: *value.(*eBpfCacheVal),
	}
	m.updates <- u
	return nil
}

func (m *fakeFastKernelMap) Close() error {
	m.closed.Store(true)
	return nil
}

func TestKernelModeDoesNotRetainUserspaceResponse(t *testing.T) {
	now := time.Unix(1000, 0)
	m := &fakeFastKernelMap{updates: make(chan fastKernelUpdate, 1)}
	deps := testFastCacheDeps(now)
	deps.loadKernelMap = func() (fastKernelMap, error) { return m, nil }
	fc, err := newFastCacheWithDeps(resolvedFastCacheMode{kernel: true}, zap.NewNop(), deps)
	if err != nil {
		t.Fatal(err)
	}
	defer fc.Close()

	wire, _ := testFastCacheResponse(t, 7, "kernel.example.", 60)
	fc.store(wire, false, 0)
	select {
	case update := <-m.updates:
		if update.value.Len != uint16(len(wire)) {
			t.Fatalf("kernel value length = %d, want %d", update.value.Len, len(wire))
		}
		var cached dns.Msg
		if err := cached.Unpack(update.value.Data[:update.value.Len]); err != nil {
			t.Fatal(err)
		}
		if len(cached.Answer) != 1 || cached.Answer[0].Header().Ttl != fastCacheClientTTL {
			t.Fatalf("kernel answer TTL was not baked to %d", fastCacheClientTTL)
		}
	case <-time.After(time.Second):
		t.Fatal("kernel update was not written")
	}
	if fc.localCapacity() != 0 || fc.lookupLocal(0, nil) != nil {
		t.Fatal("kernel-only mode retained a userspace table")
	}
}

func TestInactiveKernelLandingDoesNotWriteSharedMap(t *testing.T) {
	now := time.Unix(1000, 0)
	m := &fakeFastKernelMap{updates: make(chan fastKernelUpdate, 1)}
	deps := testFastCacheDeps(now)
	deps.loadKernelMap = func() (fastKernelMap, error) { return m, nil }
	fc, err := newFastCacheWithDeps(resolvedFastCacheMode{kernel: true}, zap.NewNop(), deps)
	if err != nil {
		t.Fatal(err)
	}
	defer fc.Close()

	wire, _ := testFastCacheResponse(t, 8, "inactive-kernel.example.", 60)
	fc.setKernelActive(false)
	fc.store(wire, false, 0)
	select {
	case <-m.updates:
		t.Fatal("inactive kernel landing wrote the shared map")
	case <-time.After(50 * time.Millisecond):
	}

	fc.setKernelActive(true)
	fc.store(wire, false, 0)
	select {
	case <-m.updates:
	case <-time.After(time.Second):
		t.Fatal("reactivated kernel landing did not write the shared map")
	}
}

func TestFlushFastCacheRejectsOldResponsesAndQueuedKernelWrites(t *testing.T) {
	m := &fakeFastKernelMap{updates: make(chan fastKernelUpdate, 4)}
	deps := testFastCacheDeps(time.Unix(1000, 0))
	deps.loadKernelMap = func() (fastKernelMap, error) { return m, nil }
	fc, err := newFastCacheWithDeps(resolvedFastCacheMode{kernel: true, userspace: true, userspaceSize: 16}, zap.NewNop(), deps)
	if err != nil {
		t.Fatal(err)
	}
	defer fc.Close()
	server := &UdpServer{fastCache: fc}
	oldWire, _ := testFastCacheResponse(t, 1, "old.example.", 60)
	oldQuestion, _ := fastQuestionWire(oldWire)
	oldHash := calcFNV1a(oldQuestion)
	oldEpoch := fc.flushEpoch.Load()
	fc.store(oldWire, false, oldEpoch)
	select {
	case <-m.updates:
	case <-time.After(time.Second):
		t.Fatal("initial kernel update did not arrive")
	}
	if fc.lookupLocal(oldHash, oldQuestion) == nil {
		t.Fatal("initial userspace entry is missing")
	}

	clear, resume := server.BeginFastCacheFlush()
	if fc.lookupLocal(oldHash, oldQuestion) != nil {
		t.Fatal("userspace lookup found an answer while flushing")
	}
	clearErr := clear()
	resume()
	if clearErr != nil || m.clears.Load() == 0 {
		t.Fatalf("kernel clear was not completed: %v", clearErr)
	}
	fc.store(oldWire, false, oldEpoch)
	fc.enqueueKernel(fastKernelUpdate{hash: oldHash, epoch: oldEpoch})
	if fc.lookupLocal(oldHash, oldQuestion) != nil {
		t.Fatal("an old response repopulated the userspace table after the flush")
	}

	newWire, _ := testFastCacheResponse(t, 2, "new.example.", 60)
	newQuestion, _ := fastQuestionWire(newWire)
	newHash := calcFNV1a(newQuestion)
	fc.store(newWire, false, fc.flushEpoch.Load())
	if fc.lookupLocal(newHash, newQuestion) == nil {
		t.Fatal("userspace cache did not accept an answer after the flush")
	}
	select {
	case update := <-m.updates:
		if update.hash != newHash {
			t.Fatal("kernel cache published an update from before the flush")
		}
	case <-time.After(time.Second):
		t.Fatal("new kernel update did not arrive")
	}
}
