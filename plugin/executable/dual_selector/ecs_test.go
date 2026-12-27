package dual_selector

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/IrineSistiana/mosdns/v5/coremain"
	"github.com/IrineSistiana/mosdns/v5/pkg/ecs"
	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/sequence"
	"github.com/miekg/dns"
)

func TestPreferredTypeCacheIsolatesECSClients(t *testing.T) {
	plugins := map[string]any{}
	m := coremain.NewTestMosdnsWithPlugins(plugins)
	m.RegisterForwardECS("resolver", []coremain.UpstreamOverrideConfig{{Enabled: true, ECS: &ecs.Args{Send: true}}})
	s := NewPreferIpv6(sequence.NewBQ(m, m.Logger()))
	defer s.Close()
	plugins["selector"] = s
	plugins["resolver"] = sequence.ExecutableFunc(func(_ context.Context, qc *query_context.Context) error {
		q := qc.Q()
		r := new(dns.Msg).SetReply(q)
		switch q.Question[0].Qtype {
		case dns.TypeAAAA:
			if qc.ServerMeta.ClientAddr.String() == "192.0.2.1" {
				r.Answer = []dns.RR{&dns.AAAA{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60}, AAAA: net.ParseIP("2001:db8::1")}}
			}
		case dns.TypeA:
			r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 2)}}
		}
		qc.SetResponse(r)
		return nil
	})
	flow, err := sequence.NewSequence(coremain.NewBP("dual", m), []sequence.RuleArgs{{Exec: []any{"$selector", "$resolver"}}})
	if err != nil {
		t.Fatal(err)
	}
	query := func(addr string, qtype uint16) *query_context.Context {
		qc := query_context.NewContext(new(dns.Msg).SetQuestion("dual.example.", qtype))
		qc.ServerMeta.ClientAddr = netip.MustParseAddr(addr)
		if err := flow.Exec(context.Background(), qc); err != nil {
			t.Fatal(err)
		}
		return qc
	}
	if q := query("192.0.2.1", dns.TypeAAAA); len(q.R().Answer) != 1 {
		t.Fatal("preferred type unavailable for first client")
	}
	if q := query("192.0.2.1", dns.TypeA); len(q.R().Answer) != 0 {
		t.Fatal("cached preferred type was not used for same client")
	}
	if q := query("192.0.2.2", dns.TypeA); len(q.R().Answer) != 1 {
		t.Fatal("another client's preferred type suppressed the A response")
	}
}
