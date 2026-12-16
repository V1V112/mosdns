package fastforward

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/pool"
	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/miekg/dns"
)

type answerTestUpstream func(context.Context, []byte) (*[]byte, error)

func (f answerTestUpstream) ExchangeContext(ctx context.Context, wire []byte) (*[]byte, error) {
	return f(ctx, wire)
}

func (answerTestUpstream) Close() error { return nil }

func TestForwardDoesNotQueryOneUpstreamRepeatedly(t *testing.T) {
	var calls atomic.Int32
	u := newWrapper(0, UpstreamConfig{}, t.Name())
	u.u = answerTestUpstream(func(_ context.Context, wire []byte) (*[]byte, error) {
		calls.Add(1)
		var q dns.Msg
		if err := q.Unpack(wire); err != nil {
			return nil, err
		}
		return pool.PackBuffer(new(dns.Msg).SetRcode(&q, dns.RcodeNameError))
	})
	f := &Forward{args: &Args{Concurrent: 3}, us: []*upstreamWrapper{u}}
	r, err := testQuery(f)
	if err != nil || r.Rcode != dns.RcodeNameError || calls.Load() != 1 {
		t.Fatalf("reply = %v, error = %v, upstream calls = %d; want NXDOMAIN from one call", r, err, calls.Load())
	}
}

func TestForwardReturnsTXTWithoutWaitingForOtherUpstream(t *testing.T) {
	slow := newWrapper(0, UpstreamConfig{}, t.Name())
	releaseSlow := make(chan struct{})
	defer close(releaseSlow)
	slow.u = answerTestUpstream(func(ctx context.Context, _ []byte) (*[]byte, error) {
		select {
		case <-releaseSlow:
			return nil, context.Canceled
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	fast := newWrapper(1, UpstreamConfig{}, t.Name())
	fast.u = answerTestUpstream(func(_ context.Context, wire []byte) (*[]byte, error) {
		var q dns.Msg
		if err := q.Unpack(wire); err != nil {
			return nil, err
		}
		r := new(dns.Msg).SetReply(&q)
		r.Answer = []dns.RR{
			&dns.TXT{Hdr: dns.RR_Header{Name: "target.example.", Rrtype: dns.TypeTXT, Class: dns.ClassINET}, Txt: []string{"ok"}},
			&dns.CNAME{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET}, Target: "target.example."},
		}
		return pool.PackBuffer(r)
	})
	f := &Forward{args: &Args{Concurrent: 2}, us: []*upstreamWrapper{slow, fast}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	q := new(dns.Msg).SetQuestion("client.example.", dns.TypeTXT)
	if _, err := f.exchange(ctx, query_context.NewContext(q), f.us); err != nil {
		t.Fatalf("did not return the matching TXT answer: %v", err)
	}
}

func TestAnswersQuestionRequiresPositiveRecordForRequestedNameAndType(t *testing.T) {
	q := new(dns.Msg).SetQuestion("example.com.", dns.TypeMX)
	mx := &dns.MX{Hdr: dns.RR_Header{Name: "unrelated.example.", Rrtype: dns.TypeMX, Class: dns.ClassINET}, Mx: "mail.example."}
	r := new(dns.Msg).SetReply(q)
	r.Answer = []dns.RR{mx}
	if answersQuestion(r, q.Question[0]) {
		t.Fatal("accepted the right record type for an unrelated name")
	}
	mx.Hdr.Name = q.Question[0].Name
	r.Rcode = dns.RcodeNameError
	if answersQuestion(r, q.Question[0]) {
		t.Fatal("accepted NXDOMAIN as a positive answer")
	}
	r.Rcode = dns.RcodeSuccess
	if !answersQuestion(r, q.Question[0]) {
		t.Fatal("rejected the requested MX record")
	}
}
