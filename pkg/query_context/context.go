/*
 * Copyright (C) 2020-2022, IrineSistiana
 *
 * This file is part of mosdns.
 *
 * mosdns is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * mosdns is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package query_context

import (
	"sync/atomic"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/ecs"
	"github.com/IrineSistiana/mosdns/v5/pkg/server"
	"github.com/miekg/dns"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

const (
	// KeyDomainSet is the key for storing the matched domain_set name in the context.
	KeyDomainSet uint32 = iota + 100 // Use a number unlikely to conflict with internal keys.

	// KeyCacheRefresh marks an internal cache refresh replay. Its value is the
	// boolean true. Plugins with client-visible side effects should use
	// IsCacheRefresh instead of reading the raw value.
	KeyCacheRefresh
)

const (
	edns0Size = 1200
)

// Context is a query context that pass through plugins.
// All Context funcs are not safe for concurrent use.
type Context struct {
	TraceID   string
	id        uint32
	startTime time.Time

	// ServerMeta contains some meta info from the server.
	// It is read-only.
	ServerMeta ServerMeta
	query      *dns.Msg // always has one question.
	clientOpt  *dns.OPT // may be nil

	resp               *dns.Msg
	respOpt            *dns.OPT // nil if clientOpt == nil
	upstreamOpt        *dns.OPT // may be nil
	forwardQueryOpt    *dns.OPT // actual upstream OPT when forward added ECS
	forwardedECS       bool
	echoedForwardECS   bool
	invalidUpstreamECS bool

	// lazy init.
	kv        map[uint32]any
	marks     map[uint32]struct{}
	fastFlags uint64
	// fastCacheObservation is deliberately separate from kv and ServerMeta.
	// Ordinary Context copies share the one-shot token, so parallel fallback
	// branches can consume a fast-cache sample at most once. Background replay
	// and lazy-refresh copies intentionally do not carry it.
	fastCacheObservation *fastCacheObservation

	// Extreme Performance Patch: Cache for fast matching
	FastQName string
	FastQType uint16
}

type fastCacheObservation struct {
	hits atomic.Uint32
}

var (
	contextUid atomic.Uint32
	// Performance patch: preset seed
	traceSeed = uint32(time.Now().UnixNano())

	// GlobalSwitchMask mirrors the state of 16 switchers into a bitmask (Bits 32-47)
	GlobalSwitchMask atomic.Uint64
)

const hexTable = "0123456789abcdef"

const (
	// switchN mirrors its state into fast flag bit switchFlagBase+N-1.
	switchFlagBase  = 32
	switchFlagCount = 16
)

// SwitchOfFastFlag returns N if fast flag f carries the state of switchN
// (see GlobalSwitchMask), or 0 if f is not a switch state bit.
func SwitchOfFastFlag(f uint8) int {
	if f >= switchFlagBase && f < switchFlagBase+switchFlagCount {
		return int(f-switchFlagBase) + 1
	}
	return 0
}

func newTraceIdentity() (uint32, string) {
	id := contextUid.Add(1)
	val := traceSeed ^ id

	// Performance optimization: manual hex string construction (8 chars).
	// string(b[:]) triggers only one allocation here.
	var b [8]byte
	b[0] = hexTable[(val>>28)&0x0f]
	b[1] = hexTable[(val>>24)&0x0f]
	b[2] = hexTable[(val>>20)&0x0f]
	b[3] = hexTable[(val>>16)&0x0f]
	b[4] = hexTable[(val>>12)&0x0f]
	b[5] = hexTable[(val>>8)&0x0f]
	b[6] = hexTable[(val>>4)&0x0f]
	b[7] = hexTable[val&0x0f]
	return id, string(b[:])
}

type ServerMeta = server.QueryMeta

// NewContext creates a new query Context.
// q must have one question.
// NewContext takes the ownership of q.
func NewContext(q *dns.Msg) *Context {
	id, traceID := newTraceIdentity()

	ctx := &Context{
		TraceID:   traceID,
		id:        id,
		startTime: time.Now(),
		query:     q,
		clientOpt: addNewAndSwapOldOpt(q),
		fastFlags: GlobalSwitchMask.Load(),
	}

	if len(q.Question) > 0 {
		ctx.FastQName = q.Question[0].Name
		ctx.FastQType = q.Question[0].Qtype
	}

	if ctx.clientOpt != nil {
		ctx.respOpt = newOpt()

		// RFC 3225 3
		// The DO bit of the query MUST be copied in the response.
		if ctx.clientOpt.Do() {
			setDo(ctx.respOpt, true)
		}
	}
	return ctx
}

// Id returns the Context id.
// Note: This id is not the dns msg id.
// It's a unique uint32 growing with the number of query.
func (ctx *Context) Id() uint32 {
	return ctx.id
}

// StartTime returns the time when the Context was created.
func (ctx *Context) StartTime() time.Time {
	return ctx.startTime
}

// RenewTrace assigns a new identity and restarts elapsed-time accounting.
// Background replays should call this immediately before execution so their
// logs are not attributed to the client request that originally populated the
// cache.
func (ctx *Context) RenewTrace() {
	previousStart := ctx.startTime
	ctx.id, ctx.TraceID = newTraceIdentity()
	ctx.startTime = time.Now()
	// Some platforms expose a coarse wall-clock resolution. A replay started
	// immediately after its source context was copied can therefore observe the
	// exact same timestamp. Keep the new trace's start strictly newer so logs and
	// elapsed-time accounting cannot be mistaken for the client request.
	if !ctx.startTime.After(previousStart) {
		ctx.startTime = previousStart.Add(time.Nanosecond)
	}
}

// Q returns the query msg that will be forward to upstream.
// It always returns a non-nil msg with one question and EDNS0 OPT.
// If Caller want to modify the msg, be sure not to break those conditions.
func (ctx *Context) Q() *dns.Msg {
	return ctx.query
}

// QQuestion returns the query question.
func (ctx *Context) QQuestion() dns.Question {
	return ctx.query.Question[0]
}

// QOpt returns the query opt. It always returns a non-nil opt.
// It's a helper func for searching opt in Q() manually.
func (ctx *Context) QOpt() *dns.OPT {
	opt := findOpt(ctx.query)
	if opt == nil {
		panic("query opt is missing")
	}
	return opt
}

// ClientOpt returns the OPT rr from client. Maybe nil, if client does not send it.
// Plugins that responsible for handling EDNS0 option should
// check ClientOpt and pick/add options into Q() on demand.
// The OPT is read-only.
func (ctx *Context) ClientOpt() *dns.OPT {
	return ctx.clientOpt
}

// SetResponse sets m as response. It takes the ownership of m.
// If m is nil. It removes existing response.
func (ctx *Context) SetResponse(m *dns.Msg) {
	ctx.resp = m
	ctx.clearForwardECSEcho()
	ctx.forwardQueryOpt = nil
	ctx.forwardedECS = false
	ctx.invalidUpstreamECS = false
	if m == nil {
		ctx.upstreamOpt = nil
	} else {
		ctx.upstreamOpt = popOpt(m)
		// A malformed response supplied by another plugin must not leak
		// a second OPT to the client or become cacheable.
		if findOpt(m) != nil {
			for popOpt(m) != nil {
			}
			ctx.upstreamOpt = nil
			ctx.MarkInvalidUpstreamECS()
		}
	}
}

// SetForwardECS records the actual query OPT of the upstream that supplied
// the selected response. The OPT belongs to that query and is immutable here.
func (ctx *Context) SetForwardECS(opt *dns.OPT, forwarded bool) {
	ctx.forwardQueryOpt = opt
	ctx.forwardedECS = forwarded
	if !ecs.ValidateResponse(opt, ctx.upstreamOpt) || (forwarded && !ecs.SameQuery(opt, ctx.clientOpt)) {
		ctx.MarkInvalidUpstreamECS()
	}
	if forwarded && !ctx.invalidUpstreamECS {
		ctx.echoForwardedECS()
	}
}

// MarkInvalidUpstreamECS associates an ECS protocol error with the selected
// response, so a later query or response OPT edit cannot make it cacheable.
func (ctx *Context) MarkInvalidUpstreamECS() {
	ctx.invalidUpstreamECS = true
	ctx.clearForwardECSEcho()
}

func (ctx *Context) InvalidUpstreamECS() bool {
	return ctx.invalidUpstreamECS
}

// ForwardECS returns response-associated ECS information for cache validation.
func (ctx *Context) ForwardECS() (*dns.OPT, bool) {
	return ctx.forwardQueryOpt, ctx.forwardedECS
}

// EchoedClientECS reports that a legacy ECS handler validated and echoed the
// client ECS into this response. Cache layers use it to retain that provenance
// even when the handler did not request permanent ForwardECS metadata.
func (ctx *Context) EchoedClientECS() bool {
	return ctx.echoedForwardECS
}

// EchoClientECS is shared by the older ECS-forwarding plugins. When the
// instance uses per-upstream ECS, retain the actual forwarded prefix so a
// cache placed before the plugin can reproduce the echo on a hit.
func (ctx *Context) EchoClientECS(remember bool) {
	if ctx.invalidUpstreamECS {
		return
	}
	if ctx.forwardQueryOpt != nil {
		// A downstream forward already recorded the winning query. Do not
		// expose its preset or overwrite its response-associated metadata.
		if ctx.forwardedECS {
			ctx.echoForwardedECS()
		}
		return
	}
	response, valid := ecs.ValidatedResponse(ctx.clientOpt, ctx.upstreamOpt)
	if !valid || response == nil {
		return
	}
	if remember {
		ctx.SetForwardECS(copyOpt(ctx.clientOpt), true)
	} else {
		ctx.echoForwardedECS()
	}
}

func (ctx *Context) echoForwardedECS() {
	if ctx.respOpt == nil {
		return
	}
	option, valid := ecs.SingleOption(ctx.upstreamOpt)
	existing, validExisting := ecs.SingleOption(ctx.respOpt)
	if valid && option != nil && validExisting && existing == nil {
		ctx.respOpt.Option = append(ctx.respOpt.Option, ecs.CloneSubnet(option))
		ctx.echoedForwardECS = true
	}
}

func (ctx *Context) clearForwardECSEcho() {
	if !ctx.echoedForwardECS {
		return
	}
	ctx.echoedForwardECS = false
	removeECSOption(ctx.respOpt)
}

func removeECSOption(opt *dns.OPT) {
	if opt != nil {
		for i, option := range opt.Option {
			if option.Option() == dns.EDNS0SUBNET {
				opt.Option = append(opt.Option[:i], opt.Option[i+1:]...)
				break
			}
		}
	}
}

// R returns the response that will be sent to client. It might be nil.
// Note: R does not have EDNS0. Caller MUST NOT add a dns.OPT into R.
// Use RespOpt() instead.
func (ctx *Context) R() *dns.Msg {
	return ctx.resp
}

// RespOpt returns the OPT that will be sent to client.
// If client support EDNS0, then RespOpt always returns a non-nil OPT.
// No matter what R() returns.
// Otherwise, RespOpt returns nil.
func (ctx *Context) RespOpt() *dns.OPT {
	return ctx.respOpt
}

// UpstreamOpt returns the OPT from upstream. May be nil.
// Plugins that responsible for handling EDNS0 option should
// check UpstreamOpt and pick/add options into RespOpt on demand.
// The OPT is read-only.
func (ctx *Context) UpstreamOpt() *dns.OPT {
	return ctx.upstreamOpt
}

// SetUpstreamOpt replaces the OPT received from upstream. Passing nil clears
// the existing OPT. The supplied OPT remains owned by the caller; Context
// stores and owns a deep copy of it.
//
// When restoring a response and its upstream OPT separately (for example from
// a cache), call SetResponse before SetUpstreamOpt because SetResponse updates
// the upstream OPT extracted from the response.
func (ctx *Context) SetUpstreamOpt(opt *dns.OPT) {
	ctx.upstreamOpt = copyOpt(opt)
	if ctx.forwardQueryOpt != nil {
		ctx.clearForwardECSEcho()
		ctx.SetForwardECS(ctx.forwardQueryOpt, ctx.forwardedECS)
	}
}

// MarkCacheRefresh marks this Context as an internal cache refresh replay.
func (ctx *Context) MarkCacheRefresh() {
	ctx.StoreValue(KeyCacheRefresh, true)
}

// IsCacheRefresh reports whether this Context is an internal cache refresh
// replay.
func (ctx *Context) IsCacheRefresh() bool {
	v, _ := ctx.GetValue(KeyCacheRefresh)
	refreshing, _ := v.(bool)
	return refreshing
}

// InfoField returns a zap.Field contains a brief summary of this Context.
// Useful in log.
func (ctx *Context) InfoField() zap.Field {
	return zap.Object("query", ctx)
}

// Copy deep copies this Context.
// See CopyTo.
func (ctx *Context) Copy() *Context {
	newCtx := new(Context)
	ctx.CopyTo(newCtx)
	return newCtx
}

// CopyWithoutResponse deep copies this Context without copying its response
// or upstream OPT. The returned Context retains the query state, response OPT,
// values, marks, fast flags, and server metadata needed to replay the query.
//
// As with CopyTo, values stored by StoreValue are not deep-copied, but the
// values map itself is copied.
func (ctx *Context) CopyWithoutResponse() *Context {
	serverMeta := ctx.ServerMeta
	serverMeta.FastCacheHits = 0
	d := &Context{
		TraceID:   ctx.TraceID,
		id:        ctx.id,
		startTime: ctx.startTime,

		ServerMeta: serverMeta,
		query:      ecs.CopyQuery(ctx.query),
		clientOpt:  copyOpt(ctx.clientOpt),

		kv:        copyMap(ctx.kv),
		marks:     copyMap(ctx.marks),
		fastFlags: ctx.fastFlags,

		FastQName: ctx.FastQName,
		FastQType: ctx.FastQType,
	}
	if ctx.respOpt != nil {
		d.respOpt = copyOpt(ctx.respOpt)
		if ctx.echoedForwardECS {
			removeECSOption(d.respOpt)
		}
	}
	return d
}

// CopyTo deep copies this Context to d.
// Note that values that stored by StoreValue is not deep-copied.
func (ctx *Context) CopyTo(d *Context) *Context {
	d.TraceID = ctx.TraceID
	d.id = ctx.id
	d.startTime = ctx.startTime

	d.ServerMeta = ctx.ServerMeta
	d.ServerMeta.FastCacheHits = 0
	d.query = ecs.CopyQuery(ctx.query)
	d.clientOpt = ctx.clientOpt

	if ctx.resp != nil {
		d.resp = ctx.resp.Copy()
	} else {
		d.resp = nil
	}
	d.respOpt = copyOpt(ctx.respOpt)
	d.upstreamOpt = ctx.upstreamOpt
	d.forwardQueryOpt = ctx.forwardQueryOpt
	d.forwardedECS = ctx.forwardedECS
	d.echoedForwardECS = ctx.echoedForwardECS
	d.invalidUpstreamECS = ctx.invalidUpstreamECS

	d.kv = copyMap(ctx.kv)
	d.marks = copyMap(ctx.marks)
	d.fastFlags = ctx.fastFlags
	d.fastCacheObservation = ctx.fastCacheObservation

	d.FastQName = ctx.FastQName
	d.FastQType = ctx.FastQType
	return d
}

// SetFastCacheHits installs a one-shot aggregate of real client hits served by
// fast_cache. It is intentionally not part of ReplaySnapshot.
func (ctx *Context) SetFastCacheHits(hits uint32) {
	if ctx == nil || hits == 0 {
		return
	}
	observation := &fastCacheObservation{}
	observation.hits.Store(hits)
	ctx.fastCacheObservation = observation
}

// ConsumeFastCacheHits returns the aggregate once. Context copies used by
// parallel sequence branches share the same atomic token, preventing double
// accounting.
func (ctx *Context) ConsumeFastCacheHits() uint32 {
	hits, _ := ctx.TakeFastCacheHits()
	return hits
}

// PeekFastCacheHits returns the currently unconsumed fast-cache hit aggregate
// without changing the shared one-shot token. Context copies therefore observe
// the same value until one branch consumes it. present remains true after
// consumption so another branch can distinguish a consumed shared sample from
// an ordinary request with no fast-cache observation.
func (ctx *Context) PeekFastCacheHits() (hits uint32, present bool) {
	if ctx == nil || ctx.fastCacheObservation == nil {
		return 0, false
	}
	return ctx.fastCacheObservation.hits.Load(), true
}

// TakeFastCacheHits also reports whether this Context belongs to a copied
// fast-cache refresh request. present=true with hits=0 means another parallel
// branch already consumed the shared sample and this branch must not add an
// extra ordinary hit.
func (ctx *Context) TakeFastCacheHits() (hits uint32, present bool) {
	if ctx == nil || ctx.fastCacheObservation == nil {
		return 0, false
	}
	return ctx.fastCacheObservation.hits.Swap(0), true
}

// StoreValue stores any v in to this Context
// k MUST from RegKey.
func (ctx *Context) StoreValue(k uint32, v any) {
	if ctx.kv == nil {
		ctx.kv = make(map[uint32]any)
	}
	ctx.kv[k] = v
}

// GetValue returns the value stored by StoreValue.
func (ctx *Context) GetValue(k uint32) (any, bool) {
	v, ok := ctx.kv[k]
	return v, ok
}

// DeleteValue deletes value k from Context
func (ctx *Context) DeleteValue(k uint32) {
	delete(ctx.kv, k)
}

// SetMark marks this Context with given mark.
func (ctx *Context) SetMark(m uint32) {
	if ctx.marks == nil {
		ctx.marks = make(map[uint32]struct{})
	}
	ctx.marks[m] = struct{}{}
}

// HasMark reports whether this mark m was marked by SetMark.
func (ctx *Context) HasMark(m uint32) bool {
	_, ok := ctx.marks[m]
	return ok
}

// DeleteMark deletes mark m from this Context.
func (ctx *Context) DeleteMark(m uint32) {
	delete(ctx.marks, m)
}

func (ctx *Context) SetFastFlag(f uint8) {
	if f < 64 {
		ctx.fastFlags |= (1 << f)
	}
}

func (ctx *Context) HasFastFlag(f uint8) bool {
	if f < 64 {
		return (ctx.fastFlags & (1 << f)) != 0
	}
	return false
}

func (ctx *Context) DeleteFastFlag(f uint8) {
	if f < 64 {
		ctx.fastFlags &^= (1 << f)
	}
}

// Extreme Performance Patch: Bulk apply flags from bypass engine
func (ctx *Context) ApplyFastFlags(flags uint64) {
	ctx.fastFlags |= flags
}

// MarshalLogObject implements zapcore.ObjectMarshaler.
func (ctx *Context) MarshalLogObject(encoder zapcore.ObjectEncoder) error {
	encoder.AddString("trace", ctx.TraceID)
	encoder.AddUint32("uqid", ctx.id)

	if clientAddr := ctx.ServerMeta.ClientAddr; clientAddr.IsValid() {
		zap.Stringer("client", clientAddr).AddTo(encoder)
	}

	question := ctx.query.Question[0]
	encoder.AddString("qname", question.Name)
	encoder.AddUint16("qtype", question.Qtype)
	encoder.AddUint16("qclass", question.Qclass)

	if r := ctx.resp; r != nil {
		encoder.AddInt("rcode", r.Rcode)
	}
	encoder.AddDuration("elapsed", time.Since(ctx.startTime))
	return nil
}

func copyMap[K comparable, V any](m map[K]V) map[K]V {
	if m == nil {
		return nil
	}
	cm := make(map[K]V, len(m))
	for k, v := range m {
		cm[k] = v
	}
	return cm
}

func copyOpt(opt *dns.OPT) *dns.OPT {
	return ecs.CopyOPT(opt)
}

func addNewAndSwapOldOpt(m *dns.Msg) *dns.OPT {
	for i := len(m.Extra) - 1; i >= 0; i-- {
		// If m has oldOpt
		if oldOpt, ok := m.Extra[i].(*dns.OPT); ok {
			// replace it directly
			m.Extra[i] = newOpt()
			return oldOpt
		}
	}
	m.Extra = append(m.Extra, newOpt())
	return nil
}

func popOpt(m *dns.Msg) *dns.OPT {
	for i := len(m.Extra) - 1; i >= 0; i-- {
		if opt, ok := m.Extra[i].(*dns.OPT); ok {
			m.Extra = append(m.Extra[:i], m.Extra[i+1:]...)
			return opt
		}
	}
	return nil
}

func findOpt(m *dns.Msg) *dns.OPT {
	for i := len(m.Extra) - 1; i >= 0; i-- {
		if opt, ok := m.Extra[i].(*dns.OPT); ok {
			return opt
		}
	}
	return nil
}

func newOpt() *dns.OPT {
	opt := new(dns.OPT)
	opt.Hdr.Name = "."
	opt.Hdr.Rrtype = dns.TypeOPT
	opt.SetUDPSize(edns0Size)
	return opt
}

func setDo(opt *dns.OPT, do bool) {
	const doBit = 1 << 15 // DNSSEC OK
	if do {
		opt.Hdr.Ttl |= doBit
	}
}
