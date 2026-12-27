package forwardedns0opt

import (
	"context"
	"net"
	"testing"

	"github.com/IrineSistiana/mosdns/v5/coremain"
	"github.com/IrineSistiana/mosdns/v5/pkg/ecs"
	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/sequence"
	"github.com/miekg/dns"
)

func TestForwardEDNS0ECSForwardsValidatedExistingQueryECS(t *testing.T) {
	subnet := &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.ParseIP("198.51.100.1")}
	q := new(dns.Msg).SetQuestion("review.example.", dns.TypeA).SetEdns0(1232, false)
	q.IsEdns0().Option = append(q.IsEdns0().Option, ecs.CloneSubnet(subnet))
	qc := query_context.NewContext(q)
	// Simulate an earlier handler that installed the client's ECS into QOpt
	// without performing the response echo itself.
	qc.QOpt().Option = append(qc.QOpt().Option, ecs.CloneSubnet(subnet))

	plugins := map[string]any{}
	m := coremain.NewTestMosdnsWithPlugins(plugins)
	plugins["forwarder"] = &forwarder{forwardTypCodes: map[uint32]struct{}{uint32(dns.EDNS0SUBNET): {}}}
	plugins["upstream"] = sequence.ExecutableFunc(func(_ context.Context, qc *query_context.Context) error {
		if option, valid := ecs.SingleOption(qc.QOpt()); !valid || option == nil {
			t.Fatal("existing query ECS was lost")
		}
		r := new(dns.Msg).SetReply(qc.Q())
		r.Answer = append(r.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: "review.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("192.0.2.1").To4(),
		})
		opt := new(dns.OPT)
		opt.Hdr.Name = "."
		opt.Hdr.Rrtype = dns.TypeOPT
		opt.Option = append(opt.Option, &dns.EDNS0_SUBNET{
			Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, SourceScope: 24,
			Address: net.ParseIP("198.51.100.1"),
		})
		r.Extra = append(r.Extra, opt)
		qc.SetResponse(r)
		return nil
	})
	seq, err := sequence.NewSequence(coremain.NewBP("forward-edns-ecs", m), []sequence.RuleArgs{{Exec: []any{"$forwarder", "$upstream"}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := seq.Exec(context.Background(), qc); err != nil {
		t.Fatal(err)
	}
	if option, valid := ecs.SingleOption(qc.RespOpt()); !valid || option == nil {
		t.Fatalf("validated upstream ECS was not copied to client response: option=%v valid=%v", option, valid)
	}
}

func TestForwardEDNS0ECSDoesNotEchoUnsolicitedUpstreamECS(t *testing.T) {
	q := new(dns.Msg).SetQuestion("local.example.", dns.TypeA).SetEdns0(1232, false)
	qc := query_context.NewContext(q)
	qc.QOpt().Option = append(qc.QOpt().Option, &dns.EDNS0_SUBNET{
		Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.ParseIP("198.51.100.1"),
	})

	plugins := map[string]any{}
	m := coremain.NewTestMosdnsWithPlugins(plugins)
	plugins["forwarder"] = &forwarder{forwardTypCodes: map[uint32]struct{}{uint32(dns.EDNS0SUBNET): {}}}
	plugins["upstream"] = sequence.ExecutableFunc(func(_ context.Context, qc *query_context.Context) error {
		r := new(dns.Msg).SetReply(qc.Q())
		r.Answer = append(r.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: "local.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("192.0.2.2").To4(),
		})
		opt := new(dns.OPT)
		opt.Hdr.Name = "."
		opt.Hdr.Rrtype = dns.TypeOPT
		opt.Option = append(opt.Option, &dns.EDNS0_SUBNET{
			Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, SourceScope: 24,
			Address: net.ParseIP("198.51.100.1"),
		})
		r.Extra = append(r.Extra, opt)
		qc.SetResponse(r)
		return nil
	})
	seq, err := sequence.NewSequence(coremain.NewBP("forward-edns-local", m), []sequence.RuleArgs{{Exec: []any{"$forwarder", "$upstream"}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := seq.Exec(context.Background(), qc); err != nil {
		t.Fatal(err)
	}
	if option, valid := ecs.SingleOption(qc.RespOpt()); !valid || option != nil {
		t.Fatalf("unsolicited local ECS was echoed: option=%v valid=%v", option, valid)
	}
}
