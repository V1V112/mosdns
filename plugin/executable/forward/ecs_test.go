package fastforward

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"

	"github.com/IrineSistiana/mosdns/v5/pkg/ecs"
	"github.com/IrineSistiana/mosdns/v5/pkg/pool"
	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/IrineSistiana/mosdns/v5/pkg/utils"
	"github.com/miekg/dns"
)

func TestForwardECSConcurrentIsolation(t *testing.T) {
	configs := []*ecs.Args{{Preset: "203.0.113.1"}, {Send: true, Mask6: 56}, nil}
	upstreams := make([]*upstreamWrapper, len(configs))
	for i, cfg := range configs {
		u := newWrapper(i, UpstreamConfig{Tag: fmt.Sprint(i), ECS: cfg}, t.Name())
		if cfg != nil {
			var err error
			u.ecs, err = ecs.NewHandler(*cfg)
			if err != nil {
				t.Fatal(err)
			}
		}
		u.u = answerTestUpstream(func(_ context.Context, wire []byte) (*[]byte, error) {
			q := new(dns.Msg)
			if err := q.Unpack(wire); err != nil {
				return nil, err
			}
			option, valid := ecs.SingleOption(q.IsEdns0())
			if !valid {
				t.Error("invalid outgoing ECS")
			}
			switch i {
			case 0:
				if option == nil || option.SourceNetmask != 24 || !option.Address.Equal(net.ParseIP("203.0.113.0")) {
					t.Errorf("preset: %v", option)
				}
			case 1:
				// Every distinct query name carries its expected IPv6 subnet.
				var id int
				fmt.Sscanf(q.Question[0].Name, "client%d.example.", &id)
				expected := net.ParseIP(fmt.Sprintf("2001:db8:%x::", id))
				if option == nil || option.SourceNetmask != 56 || !option.Address.Equal(expected) {
					t.Errorf("send: %v want %v", option, expected)
				}
			case 2:
				if option != nil {
					t.Errorf("unconfigured upstream received ECS: %v", option)
				}
			}
			// Force the normal all-responses selection path so the test waits
			// for every upstream rather than leaving asynchronous checks behind.
			return pool.PackBuffer(new(dns.Msg).SetRcode(q, dns.RcodeNameError))
		})
		upstreams[i] = u
	}
	f := &Forward{args: &Args{Concurrent: 3}, us: upstreams}
	var wg sync.WaitGroup
	for i := 1; i <= 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			q := query_context.NewContext(new(dns.Msg).SetQuestion(fmt.Sprintf("client%d.example.", i), dns.TypeA))
			q.ServerMeta.ClientAddr = netip.MustParseAddr(fmt.Sprintf("2001:db8:%x::1", i))
			if err := f.Exec(context.Background(), q); err != nil {
				t.Error(err)
			}
			if option, _ := ecs.SingleOption(q.QOpt()); option != nil {
				t.Errorf("shared query mutated: %v", option)
			}
		}()
	}
	wg.Wait()
}

func TestForwardECSForwardedWinner(t *testing.T) {
	args := new(Args)
	if err := utils.WeakDecode(map[string]any{"upstreams": []any{map[string]any{"addr": "127.0.0.1", "ecs": map[string]any{"forward": true, "preset": "203.0.113.1", "send": true, "mask4": 25, "mask6": 56}}}}, args); err != nil {
		t.Fatal(err)
	}
	cfg := args.Upstreams[0].ECS
	if cfg == nil || !cfg.Forward || !cfg.Send || cfg.Mask4 != 25 || cfg.Mask6 != 56 {
		t.Fatalf("decoded ECS: %#v", cfg)
	}
	u := newWrapper(0, args.Upstreams[0], t.Name())
	var err error
	u.ecs, err = ecs.NewHandler(*cfg)
	if err != nil {
		t.Fatal(err)
	}
	u.u = answerTestUpstream(func(_ context.Context, wire []byte) (*[]byte, error) {
		q := new(dns.Msg)
		if err := q.Unpack(wire); err != nil {
			return nil, err
		}
		option, _ := ecs.SingleOption(q.IsEdns0())
		if option == nil || option.SourceNetmask != 20 || !option.Address.Equal(net.ParseIP("198.51.96.0")) {
			return nil, fmt.Errorf("wrong forwarded ECS: %v", option)
		}
		r := new(dns.Msg).SetReply(q)
		r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(1, 2, 3, 4)}}
		option.SourceScope = 16
		r.Extra = append(r.Extra, q.IsEdns0())
		return pool.PackBuffer(r)
	})
	f := &Forward{args: &Args{Concurrent: 1}, us: []*upstreamWrapper{u}, tag2Upstream: map[string]*upstreamWrapper{"selected": u}}
	q := new(dns.Msg).SetQuestion("forward.example.", dns.TypeA).SetEdns0(1232, false)
	q.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 20, Address: net.ParseIP("198.51.100.7")}}
	qc := query_context.NewContext(q)
	if err := f.Exec(context.Background(), qc); err != nil {
		t.Fatal(err)
	}
	sent, forwarded := qc.ForwardECS()
	if !forwarded || !ecs.ValidateResponse(sent, qc.UpstreamOpt()) {
		t.Fatal("selected query metadata is missing")
	}
	echoed, _ := ecs.SingleOption(qc.RespOpt())
	if echoed == nil || echoed.SourceScope != 16 {
		t.Fatalf("missing client ECS echo: %v", echoed)
	}
	echoed.Address[0] ^= 0xff
	if !ecs.ValidateResponse(sent, qc.UpstreamOpt()) {
		t.Fatal("modifying the client response ECS changed the selected upstream's ECS")
	}
	if option, _ := ecs.SingleOption(qc.QOpt()); option != nil {
		t.Fatal("forward changed shared query OPT")
	}
	snapshot, err := qc.SnapshotForReplay()
	if err != nil {
		t.Fatal(err)
	}
	replay, err := snapshot.ContextForReplay()
	if err != nil {
		t.Fatal(err)
	}
	for _, copied := range []*query_context.Context{qc.CopyWithoutResponse(), replay} {
		if previous, _ := ecs.SingleOption(copied.RespOpt()); previous != nil {
			t.Fatal("refresh copied the previous winner's ECS echo")
		}
		if client, _ := ecs.SingleOption(copied.ClientOpt()); client == nil {
			t.Fatal("refresh lost the original client ECS")
		}
	}
}

func TestForwardRejectsMalformedForwardedECSIndependently(t *testing.T) {
	configured := newWrapper(0, UpstreamConfig{Tag: "ecs"}, t.Name())
	configured.ecs, _ = ecs.NewHandler(ecs.Args{Forward: true})
	configured.u = answerTestUpstream(func(context.Context, []byte) (*[]byte, error) {
		t.Error("malformed ECS was sent to the configured upstream")
		return nil, fmt.Errorf("unexpected exchange")
	})
	plain := newWrapper(1, UpstreamConfig{Tag: "plain"}, t.Name())
	plain.u = answerTestUpstream(func(_ context.Context, wire []byte) (*[]byte, error) {
		q := new(dns.Msg)
		if err := q.Unpack(wire); err != nil {
			return nil, err
		}
		if option, _ := ecs.SingleOption(q.IsEdns0()); option != nil {
			return nil, fmt.Errorf("unconfigured upstream received ECS")
		}
		return pool.PackBuffer(new(dns.Msg).SetRcode(q, dns.RcodeNameError))
	})
	q := new(dns.Msg).SetQuestion("duplicate-ecs.example.", dns.TypeA).SetEdns0(1232, false)
	for _, address := range []string{"192.0.2.1", "198.51.100.1"} {
		q.IsEdns0().Option = append(q.IsEdns0().Option, &dns.EDNS0_SUBNET{Family: 1, SourceNetmask: 24, Code: dns.EDNS0SUBNET, Address: net.ParseIP(address)})
	}
	qc := query_context.NewContext(q)
	f := &Forward{args: &Args{Concurrent: 2}, us: []*upstreamWrapper{configured, plain}}
	if err := f.Exec(context.Background(), qc); err != nil || qc.R() == nil || qc.R().Rcode != dns.RcodeNameError {
		t.Fatalf("malformed ECS prevented the other candidate from replying: %v", err)
	}
}

func TestForwardRejectsInvalidResponseECS(t *testing.T) {
	u := newWrapper(0, UpstreamConfig{}, t.Name())
	u.u = answerTestUpstream(func(_ context.Context, wire []byte) (*[]byte, error) {
		q := new(dns.Msg)
		if err := q.Unpack(wire); err != nil {
			return nil, err
		}
		r := new(dns.Msg).SetRcode(q, dns.RcodeNameError).SetEdns0(1232, false)
		r.IsEdns0().Option = append(r.IsEdns0().Option, &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.ParseIP("198.51.100.0")})
		return pool.PackBuffer(r)
	})
	f := &Forward{args: &Args{Concurrent: 1}, us: []*upstreamWrapper{u}}
	qc := query_context.NewContext(new(dns.Msg).SetQuestion("unsolicited-ecs.example.", dns.TypeA))
	if err := f.Exec(context.Background(), qc); err == nil || qc.R() != nil {
		t.Fatalf("unsolicited ECS was accepted: %v", err)
	}
	// A positive response with invalid ECS must not beat even a valid negative
	// response from another concurrent candidate, regardless of arrival order.
	u.ecs, _ = ecs.NewHandler(ecs.Args{Preset: "203.0.113.1"})
	u.u = answerTestUpstream(func(_ context.Context, wire []byte) (*[]byte, error) {
		q := new(dns.Msg)
		if err := q.Unpack(wire); err != nil {
			return nil, err
		}
		r := new(dns.Msg).SetReply(q)
		r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(1, 2, 3, 4)}}
		option, _ := ecs.SingleOption(q.IsEdns0())
		option.Address = net.ParseIP("198.51.100.0")
		r.Extra = append(r.Extra, q.IsEdns0())
		return pool.PackBuffer(r)
	})
	valid := newWrapper(1, UpstreamConfig{}, t.Name())
	valid.u = answerTestUpstream(func(_ context.Context, wire []byte) (*[]byte, error) {
		q := new(dns.Msg)
		if err := q.Unpack(wire); err != nil {
			return nil, err
		}
		return pool.PackBuffer(new(dns.Msg).SetRcode(q, dns.RcodeNameError))
	})
	f = &Forward{args: &Args{Concurrent: 2}, us: []*upstreamWrapper{u, valid}}
	qc = query_context.NewContext(new(dns.Msg).SetQuestion("invalid-winner.example.", dns.TypeA))
	if err := f.Exec(context.Background(), qc); err != nil || qc.R() == nil || qc.R().Rcode != dns.RcodeNameError || qc.InvalidUpstreamECS() {
		t.Fatalf("invalid positive ECS beat a valid response: %v", err)
	}
	if sent, _ := qc.ForwardECS(); sent != nil {
		t.Fatal("discarded response polluted the selected upstream metadata")
	}
}

func TestForwardRejectsMultipleOPTRecords(t *testing.T) {
	bad := newWrapper(0, UpstreamConfig{}, t.Name())
	bad.ecs, _ = ecs.NewHandler(ecs.Args{Preset: "203.0.113.1"})
	bad.u = answerTestUpstream(func(_ context.Context, wire []byte) (*[]byte, error) {
		q := new(dns.Msg)
		if err := q.Unpack(wire); err != nil {
			return nil, err
		}
		r := new(dns.Msg).SetReply(q)
		r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(1, 2, 3, 4)}}
		wrong := ecs.CopyOPT(q.IsEdns0())
		wrong.Option[0].(*dns.EDNS0_SUBNET).Address = net.ParseIP("198.51.100.0")
		r.Extra = append(r.Extra, wrong, ecs.CopyOPT(q.IsEdns0()))
		return pool.PackBuffer(r)
	})
	good := newWrapper(1, UpstreamConfig{}, t.Name())
	good.u = answerTestUpstream(func(_ context.Context, wire []byte) (*[]byte, error) {
		q := new(dns.Msg)
		if err := q.Unpack(wire); err != nil {
			return nil, err
		}
		return pool.PackBuffer(new(dns.Msg).SetRcode(q, dns.RcodeNameError))
	})
	f := &Forward{args: &Args{Concurrent: 1}, us: []*upstreamWrapper{bad}}
	qc := query_context.NewContext(new(dns.Msg).SetQuestion("duplicate-opt.example.", dns.TypeA))
	if err := f.Exec(context.Background(), qc); err == nil || qc.R() != nil {
		t.Fatal("response with multiple OPT records was accepted")
	}
	f = &Forward{args: &Args{Concurrent: 2}, us: []*upstreamWrapper{bad, good}}
	qc = query_context.NewContext(new(dns.Msg).SetQuestion("duplicate-opt.example.", dns.TypeA))
	if err := f.Exec(context.Background(), qc); err != nil || qc.R() == nil || qc.R().Rcode != dns.RcodeNameError {
		t.Fatalf("malformed response won selection: %v", err)
	}
}
