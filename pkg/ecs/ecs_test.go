package ecs

import (
	"net"
	"testing"

	"github.com/miekg/dns"
)

func TestCopyOPTIsolatesECSAddress(t *testing.T) {
	q := new(dns.Msg).SetQuestion("example.org.", dns.TypeA).SetEdns0(1232, false)
	subnet := &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.ParseIP("192.0.2.1")}
	q.IsEdns0().Option = append(q.IsEdns0().Option, subnet)
	cloned := CopyOPT(q.IsEdns0())
	option, valid := SingleOption(cloned)
	if !valid || option == nil {
		t.Fatal("ECS copy failed")
	}
	option.Address[len(option.Address)-1] = 99
	if !subnet.Address.Equal(net.ParseIP("192.0.2.1")) {
		t.Fatal("mutating the OPT copy changed the original ECS")
	}
}
