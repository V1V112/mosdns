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

package fastforward

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"time"

	"github.com/IrineSistiana/mosdns/v5/coremain"
	"github.com/IrineSistiana/mosdns/v5/pkg/ecs"
	"github.com/IrineSistiana/mosdns/v5/pkg/pool"
	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/IrineSistiana/mosdns/v5/pkg/upstream"
	"github.com/IrineSistiana/mosdns/v5/pkg/upstream/transport"
	"github.com/IrineSistiana/mosdns/v5/pkg/utils"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/sequence"
	"github.com/miekg/dns"
	"github.com/prometheus/client_golang/prometheus"
	"go.uber.org/zap"
)

const PluginType = "forward"

func init() {
	coremain.RegNewPluginFunc(PluginType, Init, func() any { return new(Args) })
	sequence.MustRegExecQuickSetup(PluginType, quickSetup)
}

const (
	maxConcurrentQueries = 3
	queryTimeout         = time.Second * 5
)

type Args struct {
	Upstreams  []UpstreamConfig `yaml:"upstreams"`
	Concurrent int              `yaml:"concurrent"`

	// Global options.
	Socks5       string `yaml:"socks5"`
	SoMark       int    `yaml:"so_mark"`
	BindToDevice string `yaml:"bind_to_device"`
	Bootstrap    string `yaml:"bootstrap"`
	BootstrapVer int    `yaml:"bootstrap_version"`
}

type UpstreamConfig struct {
	Tag                  string    `yaml:"tag"`
	Addr                 string    `yaml:"addr"` // Required.
	ECS                  *ecs.Args `yaml:"ecs"`
	DialAddr             string    `yaml:"dial_addr"`
	IdleTimeout          int       `yaml:"idle_timeout"`
	UpstreamQueryTimeout int       `yaml:"upstream_query_timeout"` // New option for upstream timeout.

	// Deprecated: This option has no affect.
	// TODO: (v6) Remove this option.
	MaxConns           int  `yaml:"max_conns"`
	EnablePipeline     bool `yaml:"enable_pipeline"`
	EnableHTTP3        bool `yaml:"enable_http3"`
	InsecureSkipVerify bool `yaml:"insecure_skip_verify"`

	Socks5       string `yaml:"socks5"`
	SoMark       int    `yaml:"so_mark"`
	BindToDevice string `yaml:"bind_to_device"`
	Bootstrap    string `yaml:"bootstrap"`
	BootstrapVer int    `yaml:"bootstrap_version"`
}

func Init(bp *coremain.BP, args any) (any, error) {
	a := args.(*Args)
	defaults := make([]coremain.UpstreamOverrideConfig, 0, len(a.Upstreams))
	for _, u := range a.Upstreams {
		defaults = append(defaults, coremain.UpstreamOverrideConfig{
			Tag: u.Tag, Enabled: true, Protocol: protocolFromAddr(u.Addr, u.EnableHTTP3),
			Addr: u.Addr, DialAddr: u.DialAddr, IdleTimeout: u.IdleTimeout,
			UpstreamQueryTimeout: u.UpstreamQueryTimeout, EnablePipeline: u.EnablePipeline,
			EnableHTTP3: u.EnableHTTP3, InsecureSkipVerify: u.InsecureSkipVerify,
			Socks5: u.Socks5, SoMark: u.SoMark, BindToDevice: u.BindToDevice,
			Bootstrap: u.Bootstrap, BootstrapVer: u.BootstrapVer, ECS: u.ECS,
		})
	}
	coremain.RegisterUpstreamDefaults(bp.Tag(), PluginType, defaults)
	if overrides := coremain.GetUpstreamOverrides(bp.Tag()); len(overrides) > 0 {
		activeUpstreams := make([]UpstreamConfig, 0, len(overrides))
		for _, o := range overrides {
			if !o.Enabled {
				continue
			}
			activeUpstreams = append(activeUpstreams, UpstreamConfig{
				Tag: o.Tag, Addr: o.Addr, DialAddr: o.DialAddr,
				IdleTimeout: o.IdleTimeout, UpstreamQueryTimeout: o.UpstreamQueryTimeout,
				EnablePipeline: o.EnablePipeline, EnableHTTP3: o.EnableHTTP3,
				InsecureSkipVerify: o.InsecureSkipVerify, Socks5: o.Socks5,
				SoMark: o.SoMark, BindToDevice: o.BindToDevice,
				Bootstrap: o.Bootstrap, BootstrapVer: o.BootstrapVer, ECS: bp.M().EffectiveUpstreamECS(bp.Tag(), o),
			})
		}
		if len(activeUpstreams) > 0 {
			a.Upstreams = activeUpstreams
		}
	}
	f, err := NewForward(a, Opts{Logger: bp.L(), MetricsTag: bp.Tag()})
	if err != nil {
		return nil, err
	}
	if err := f.RegisterMetricsTo(prometheus.WrapRegistererWithPrefix(PluginType+"_", bp.M().GetMetricsReg())); err != nil {
		_ = f.Close()
		return nil, err
	}
	effective := make([]coremain.UpstreamOverrideConfig, 0, len(a.Upstreams))
	for _, u := range a.Upstreams {
		effective = append(effective, coremain.UpstreamOverrideConfig{Tag: u.Tag, Addr: u.Addr, Enabled: true, ECS: u.ECS})
	}
	bp.M().RegisterForwardECS(bp.Tag(), effective)
	return f, nil
}

func protocolFromAddr(addr string, enableHTTP3 bool) string {
	switch upstream.DescribeEndpoint(addr, enableHTTP3).Protocol {
	case "tcp":
		return "tcp"
	case "dot":
		return "tls"
	case "doh", "doh3":
		return "https"
	case "doq":
		return "quic"
	default:
		return "udp"
	}
}

var _ sequence.Executable = (*Forward)(nil)
var _ sequence.QuickConfigurableExec = (*Forward)(nil)

type Forward struct {
	args *Args
	tag  string

	logger       *zap.Logger
	us           []*upstreamWrapper
	tag2Upstream map[string]*upstreamWrapper // for fast tag lookup only.
}

type Opts struct {
	Logger     *zap.Logger
	MetricsTag string
}

// NewForward inits a Forward from given args.
// args must contain at least one upstream.
func NewForward(args *Args, opt Opts) (*Forward, error) {
	if len(args.Upstreams) == 0 {
		return nil, errors.New("no upstream is configured")
	}
	if opt.Logger == nil {
		opt.Logger = zap.NewNop()
	}

	f := &Forward{
		args:         args,
		tag:          opt.MetricsTag,
		logger:       opt.Logger,
		tag2Upstream: make(map[string]*upstreamWrapper),
	}

	applyGlobal := func(c *UpstreamConfig) {
		utils.SetDefaultString(&c.Socks5, args.Socks5)
		utils.SetDefaultUnsignNum(&c.SoMark, args.SoMark)
		utils.SetDefaultString(&c.BindToDevice, args.BindToDevice)
		utils.SetDefaultString(&c.Bootstrap, args.Bootstrap)
		utils.SetDefaultUnsignNum(&c.BootstrapVer, args.BootstrapVer)
	}

	for i, c := range args.Upstreams {
		if len(c.Addr) == 0 {
			_ = f.Close()
			return nil, fmt.Errorf("#%d upstream invalid args, addr is required", i)
		}
		applyGlobal(&c)

		uw := newWrapper(i, c, opt.MetricsTag)
		if c.ECS != nil {
			handler, err := ecs.NewHandler(*c.ECS)
			if err != nil {
				_ = f.Close()
				return nil, fmt.Errorf("upstream #%d (%s) ECS: %w", i, c.Tag, err)
			}
			uw.ecs = handler
		}
		uOpt := upstream.Opt{
			DialAddr:       c.DialAddr,
			Socks5:         c.Socks5,
			SoMark:         c.SoMark,
			BindToDevice:   c.BindToDevice,
			IdleTimeout:    time.Duration(c.IdleTimeout) * time.Second,
			EnablePipeline: c.EnablePipeline,
			EnableHTTP3:    c.EnableHTTP3,
			Bootstrap:      c.Bootstrap,
			BootstrapVer:   c.BootstrapVer,
			TLSConfig: &tls.Config{
				InsecureSkipVerify: c.InsecureSkipVerify,
				ClientSessionCache: tls.NewLRUClientSessionCache(4),
			},
			Logger:        opt.Logger,
			EventObserver: uw,
		}

		u, err := upstream.NewUpstream(c.Addr, uOpt)
		if err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("failed to init upstream #%d: %w", i, err)
		}
		uw.u = u
		uw.registerRuntime(opt.MetricsTag)
		f.us = append(f.us, uw)

		if len(c.Tag) > 0 {
			if _, dup := f.tag2Upstream[c.Tag]; dup {
				_ = f.Close()
				return nil, fmt.Errorf("duplicated upstream tag %s", c.Tag)
			}
			f.tag2Upstream[c.Tag] = uw
		}
	}

	return f, nil
}

func (f *Forward) RegisterMetricsTo(r prometheus.Registerer) error {
	for _, wu := range f.us {
		if err := wu.registerMetricsTo(r); err != nil {
			return err
		}
	}
	return nil
}

func (f *Forward) Exec(ctx context.Context, qCtx *query_context.Context) (err error) {
	_, err = f.exchange(ctx, qCtx, f.us)
	return err
}

// QuickConfigureExec format: [upstream_tag]...
func (f *Forward) QuickConfigureExec(args string) (any, error) {
	var us []*upstreamWrapper
	if len(args) == 0 { // No args, use all upstreams.
		us = f.us
	} else { // Pick up upstreams by tags.
		for _, tag := range strings.Fields(args) {
			u := f.tag2Upstream[tag]
			if u == nil {
				return nil, fmt.Errorf("cannot find upstream by tag %s", tag)
			}
			if !slices.Contains(us, u) {
				us = append(us, u)
			}
		}
	}
	configs := make([]coremain.UpstreamOverrideConfig, 0, len(us))
	for _, u := range us {
		configs = append(configs, coremain.UpstreamOverrideConfig{Tag: u.cfg.Tag, Addr: u.cfg.Addr, Enabled: true, ECS: u.cfg.ECS})
	}
	return &configuredForward{forward: f, upstreams: us, policy: coremain.DirectForwardECSPolicy(f.tag, configs)}, nil
}

type configuredForward struct {
	forward   *Forward
	upstreams []*upstreamWrapper
	policy    *coremain.ForwardECSPolicy
}

func (f *configuredForward) Exec(ctx context.Context, qCtx *query_context.Context) error {
	_, err := f.forward.exchange(ctx, qCtx, f.upstreams)
	return err
}

func (f *configuredForward) DirectECSPolicy() *coremain.ForwardECSPolicy { return f.policy }

func (f *Forward) Close() error {
	for _, u := range f.us {
		_ = u.Close()
	}
	return nil
}

func (f *Forward) exchange(ctx context.Context, qCtx *query_context.Context, us []*upstreamWrapper) (*dns.Msg, error) {
	if len(us) == 0 {
		return nil, errors.New("no upstream to exchange")
	}

	query := qCtx.Q()
	initialOpt, single := ecs.SingleOPT(query)
	if _, valid := ecs.ValidatedQuery(initialOpt); !single || !valid {
		return nil, errors.New("invalid query ECS")
	}
	queryPayload, err := pool.PackBuffer(query)
	if err != nil {
		return nil, err
	}
	defer pool.ReleaseBuf(queryPayload)

	concurrent := f.args.Concurrent
	if concurrent <= 0 {
		concurrent = 1
	}
	concurrent = min(concurrent, maxConcurrentQueries, len(us))

	type res struct {
		r         *dns.Msg
		err       error
		queryOpt  *dns.OPT // only set when this upstream added ECS
		forwarded bool
	}
	selectResponse := func(result res) (*dns.Msg, error) {
		qCtx.SetResponse(result.r)
		if result.queryOpt != nil {
			qCtx.SetForwardECS(result.queryOpt, result.forwarded)
		}
		return result.r, nil
	}

	resChan := make(chan res)
	done := make(chan struct{})
	defer close(done)

	var fallbackResp, otherResp res
	var firstErr error

	r := rand.Intn(len(us))
	for i := 0; i < concurrent; i++ {
		u := us[(r+i)%len(us)]
		// Only a query that actually gains ECS requires a private DNS message.
		// Build it before launching the goroutine so workers never access qCtx.
		var qc *[]byte
		var queryOpt *dns.OPT
		var forwarded bool
		if u.ecs != nil && len(query.Question) == 1 {
			option, fromClient := u.ecs.Select(qCtx.QOpt(), qCtx.ClientOpt(), query.Question[0].Qclass, qCtx.ServerMeta.ClientAddr)
			if option != nil {
				var packErr error
				if fromClient {
					subnet, valid := ecs.ValidatedQuery(qCtx.ClientOpt())
					if !valid || subnet == nil {
						packErr = errors.New("invalid client ECS")
					} else {
						option = ecs.CloneSubnet(subnet)
					}
				}
				if packErr == nil {
					private := query.Copy()
					queryOpt = private.IsEdns0()
					queryOpt.Option = append(queryOpt.Option, option)
					forwarded = fromClient
					qc, packErr = pool.PackBuffer(private)
				}
				if packErr != nil {
					// Report packing failure like an upstream failure, without
					// changing the number or ordering of selected upstreams.
					go func() {
						select {
						case resChan <- res{err: packErr}:
						case <-done:
						}
					}()
					continue
				}
			}
		}
		if qc == nil {
			qc = copyPayload(queryPayload)
		}

		upstreamTimeout := time.Duration(u.cfg.UpstreamQueryTimeout) * time.Millisecond
		if upstreamTimeout == 0 {
			upstreamTimeout = queryTimeout
		}

		go func() {
			defer pool.ReleaseBuf(qc)
			// On timeout, drop the connection that carried the query (not the
			// whole upstream), so a stale connection is re-dialed.
			upstreamCtx, cancel := context.WithTimeout(transport.WithCloseConnOnTimeout(context.Background()), upstreamTimeout)
			defer cancel()

			var r *dns.Msg
			respPayload, err := u.ExchangeContext(upstreamCtx, *qc)
			if err == nil {
				r = new(dns.Msg)
				err = r.Unpack(*respPayload)
				pool.ReleaseBuf(respPayload)
				if err != nil {
					r = nil
				}
			}
			select {
			case resChan <- res{r: r, err: err, queryOpt: queryOpt, forwarded: forwarded}:
			case <-done:
			}
		}()
	}

	for i := 0; i < concurrent; i++ {
		select {
		case result := <-resChan:
			r, err := result.r, result.err

			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}

			// Validate each candidate against its own sent ECS before it can
			// win selection, including negative or otherwise nonpositive replies.
			sentOpt := result.queryOpt
			if sentOpt == nil {
				sentOpt = initialOpt
			}
			responseOpt, single := ecs.SingleOPT(r)
			if !single || !ecs.ValidateResponse(sentOpt, responseOpt) {
				if firstErr == nil {
					firstErr = errors.New("invalid upstream response ECS")
				}
				continue
			}

			if len(query.Question) == 1 && answersQuestion(r, query.Question[0]) {
				return selectResponse(result)
			}

			// Keep the existing fallback order when no upstream returns a positive answer.
			if r.Rcode == dns.RcodeSuccess || r.Rcode == dns.RcodeNameError {
				if fallbackResp.r == nil {
					fallbackResp = result
				}
			} else if otherResp.r == nil {
				otherResp = result
			}

		case <-ctx.Done():
			return nil, context.Cause(ctx)
		}
	}

	if fallbackResp.r != nil {
		return selectResponse(fallbackResp)
	}
	if otherResp.r != nil {
		return selectResponse(otherResp)
	}
	if firstErr != nil {
		return nil, firstErr
	}

	return nil, errors.New("all upstreams failed or returned no usable response")
}

func answersQuestion(resp *dns.Msg, question dns.Question) bool {
	if !resp.Response || resp.Truncated || resp.Rcode != dns.RcodeSuccess {
		return false
	}
	var aliases map[string]string
	var otherOwners map[string]struct{}
	for _, rr := range resp.Answer {
		h := rr.Header()
		if question.Qclass != dns.ClassANY && question.Qclass != h.Class {
			continue
		}
		if cname, ok := rr.(*dns.CNAME); ok {
			if aliases == nil {
				aliases = make(map[string]string)
			}
			aliases[dns.CanonicalName(h.Name)] = dns.CanonicalName(cname.Target)
		}
		if question.Qtype != h.Rrtype && question.Qtype != dns.TypeANY {
			continue
		}
		if h.Rdlength == 0 && (h.Rrtype == dns.TypeA || h.Rrtype == dns.TypeAAAA) {
			continue
		}
		if strings.EqualFold(question.Name, h.Name) {
			return true
		}
		if otherOwners == nil {
			otherOwners = make(map[string]struct{})
		}
		otherOwners[dns.CanonicalName(h.Name)] = struct{}{}
	}
	if len(otherOwners) == 0 {
		return false
	}
	// Follow aliases in any answer order. Removing a hop also bounds loops.
	for name := dns.CanonicalName(question.Name); aliases[name] != ""; {
		target := aliases[name]
		delete(aliases, name)
		name = target
		if _, ok := otherOwners[name]; ok {
			return true
		}
	}
	return false
}

func quickSetup(bq sequence.BQ, s string) (any, error) {
	args := new(Args)
	args.Concurrent = maxConcurrentQueries
	for _, u := range strings.Fields(s) {
		args.Upstreams = append(args.Upstreams, UpstreamConfig{Addr: u})
	}
	return NewForward(args, Opts{Logger: bq.L()})
}
