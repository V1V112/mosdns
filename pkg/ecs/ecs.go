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

package ecs

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/miekg/dns"
)

type Args struct {
	Forward bool   `yaml:"forward" json:"forward"`
	Send    bool   `yaml:"send" json:"send"`
	Preset  string `yaml:"preset" json:"preset"`
	Mask4   int    `yaml:"mask4" json:"mask4"`
	Mask6   int    `yaml:"mask6" json:"mask6"`
}

type Handler struct {
	args   Args
	preset netip.Addr // unmapped
}

// CloneSubnet keeps the mutable IP slice private to the DNS message.
func CloneSubnet(subnet *dns.EDNS0_SUBNET) *dns.EDNS0_SUBNET {
	cloned := *subnet
	cloned.Address = append(net.IP(nil), subnet.Address...)
	return &cloned
}

// CopyOPT supplements dns.Copy, which copies ECS structs but shares their
// Address backing arrays. Cache entries and writable response OPTs must own
// their ECS addresses.
func CopyOPT(opt *dns.OPT) *dns.OPT {
	if opt == nil {
		return nil
	}
	cloned := dns.Copy(opt).(*dns.OPT)
	detachAddresses(cloned)
	return cloned
}

// CopyQuery extends Msg.Copy's deep-copy contract to ECS addresses, which
// can subsequently be adjusted by independent branches or lazy refreshes.
func CopyQuery(query *dns.Msg) *dns.Msg {
	cloned := query.Copy()
	if opt := cloned.IsEdns0(); opt != nil {
		detachAddresses(opt)
	}
	return cloned
}

func detachAddresses(opt *dns.OPT) {
	for _, option := range opt.Option {
		if subnet, ok := option.(*dns.EDNS0_SUBNET); ok && subnet != nil {
			subnet.Address = append(net.IP(nil), subnet.Address...)
		}
	}
}

func NewHandler(args Args) (*Handler, error) {
	var preset netip.Addr
	if len(args.Preset) > 0 {
		addr, err := netip.ParseAddr(args.Preset)
		if err != nil {
			return nil, fmt.Errorf("invalid preset address, %w", err)
		}
		preset = addr.Unmap()
	}

	checkOrInitMask := func(p *int, min, max, defaultM int) bool {
		v := *p
		if v < min || v > max {
			return false
		}
		if v == 0 {
			*p = defaultM
		}
		return true
	}
	if !checkOrInitMask(&args.Mask4, 0, 32, 24) {
		return nil, errors.New("invalid mask4")
	}
	if !checkOrInitMask(&args.Mask6, 0, 128, 48) {
		return nil, errors.New("invalid mask6")
	}

	return &Handler{args: args, preset: preset}, nil
}

// Select returns the ECS to append, if any, and whether it came from the client.
// Existing query ECS takes precedence, exactly as in ecs_handler.
func (e *Handler) Select(queryOpt, clientOpt *dns.OPT, qclass uint16, clientAddr netip.Addr) (dns.EDNS0, bool) {
	if queryOpt != nil {
		for _, o := range queryOpt.Option {
			if o != nil && o.Option() == dns.EDNS0SUBNET {
				return nil, false
			}
		}
	}
	if qclass != dns.ClassINET {
		return nil, false
	}
	if e.args.Forward && clientOpt != nil {
		for _, o := range clientOpt.Option {
			if o != nil && o.Option() == dns.EDNS0SUBNET {
				return o, true
			}
		}
	}
	if e.preset.IsValid() {
		clientAddr = e.preset
	} else if !e.args.Send || !clientAddr.IsValid() {
		return nil, false
	}
	clientAddr = clientAddr.Unmap()
	if clientAddr.Is4() {
		return newSubnet(clientAddr.AsSlice(), uint8(e.args.Mask4), false), false
	}
	return newSubnet(clientAddr.AsSlice(), uint8(e.args.Mask6), true), false
}

func newSubnet(ip net.IP, mask uint8, v6 bool) *dns.EDNS0_SUBNET {
	edns0Subnet := new(dns.EDNS0_SUBNET)
	// edns family: https://www.iana.org/assignments/address-family-numbers/address-family-numbers.xhtml
	// ipv4 = 1
	// ipv6 = 2
	if !v6 { // ipv4
		edns0Subnet.Family = 1
	} else { // ipv6
		edns0Subnet.Family = 2
	}

	edns0Subnet.SourceNetmask = mask
	edns0Subnet.Code = dns.EDNS0SUBNET
	edns0Subnet.Address = ip

	// SCOPE PREFIX-LENGTH, an unsigned octet representing the leftmost
	// number of significant bits of ADDRESS that the response covers.
	// In queries, it MUST be set to 0.
	// https://tools.ietf.org/html/rfc7871
	edns0Subnet.SourceScope = 0
	return edns0Subnet
}

// SingleOption rejects duplicate ECS options and options that claim the
// ECS code with a different concrete representation. The latter can be
// constructed by plugins even though it cannot originate from normal wire
// decoding.
func SingleOption(opt *dns.OPT) (*dns.EDNS0_SUBNET, bool) {
	if opt == nil {
		return nil, true
	}
	var found *dns.EDNS0_SUBNET
	for _, option := range opt.Option {
		if option == nil {
			return nil, false
		}
		if ecs, ok := option.(*dns.EDNS0_SUBNET); ok {
			if ecs == nil || found != nil {
				return nil, false
			}
			found = ecs
			continue
		}
		if option.Option() == dns.EDNS0SUBNET {
			return nil, false
		}
	}
	return found, true
}

// SingleOPT rejects messages with multiple EDNS OPT records. Msg.IsEdns0
// only returns the last one and would let another ECS bypass validation.
func SingleOPT(m *dns.Msg) (*dns.OPT, bool) {
	for _, rr := range m.Answer {
		if _, invalid := rr.(*dns.OPT); invalid {
			return nil, false
		}
	}
	for _, rr := range m.Ns {
		if _, invalid := rr.(*dns.OPT); invalid {
			return nil, false
		}
	}
	var found *dns.OPT
	for _, rr := range m.Extra {
		if opt, ok := rr.(*dns.OPT); ok {
			if opt == nil || found != nil {
				return nil, false
			}
			found = opt
		}
	}
	return found, true
}

// KeyFragment returns the canonical query ECS, or an empty fragment when
// there is no ECS. A malformed option must never share an ordinary key.
func KeyFragment(opt *dns.OPT) ([]byte, bool) {
	option, valid := SingleOption(opt)
	if !valid || option == nil {
		return nil, valid
	}
	return Canonical(option, true)
}

// SourceIdentity encodes the full unmapped source address, independently of
// any client-provided or locally generated ECS prefix.
func SourceIdentity(addr netip.Addr) []byte {
	addr = addr.Unmap()
	if addr.Is4() {
		ip := addr.As4()
		return append([]byte{0, 1, 32}, ip[:]...)
	}
	if addr.Is6() {
		ip := addr.As16()
		return append([]byte{0, 2, 128}, ip[:]...)
	}
	return nil
}

func Canonical(ecs *dns.EDNS0_SUBNET, requireZeroScope bool) ([]byte, bool) {
	if ecs == nil || (requireZeroScope && ecs.SourceScope != 0) {
		return nil, false
	}

	var ip net.IP
	maxBits := 0
	switch ecs.Family {
	case 1:
		ip = ecs.Address.To4()
		maxBits = net.IPv4len * 8
	case 2:
		// To16 also accepts an IPv4 address. Reject that representation for
		// family 2, matching miekg/dns's wire encoder.
		if ecs.Address.To4() != nil {
			return nil, false
		}
		ip = ecs.Address.To16()
		maxBits = net.IPv6len * 8
	default:
		return nil, false
	}
	if ip == nil || int(ecs.SourceNetmask) > maxBits || int(ecs.SourceScope) > maxBits {
		return nil, false
	}

	bits := int(ecs.SourceNetmask)
	masked := ip.Mask(net.CIDRMask(bits, maxBits))
	byteLen := (bits + 7) / 8
	client := make([]byte, 0, 3+byteLen)
	client = append(client, byte(ecs.Family>>8), byte(ecs.Family), ecs.SourceNetmask)
	client = append(client, masked[:byteLen]...)
	return client, true
}

// ValidatedQuery checks cardinality, family, source prefix and query scope.
func ValidatedQuery(opt *dns.OPT) (*dns.EDNS0_SUBNET, bool) {
	option, valid := SingleOption(opt)
	if !valid || option == nil {
		return nil, valid
	}
	_, valid = Canonical(option, true)
	return option, valid
}

func SameQuery(a, b *dns.OPT) bool {
	x, validA := SingleOption(a)
	y, validB := SingleOption(b)
	if !validA || !validB || x == nil || y == nil {
		return false
	}
	keyA, validA := Canonical(x, true)
	keyB, validB := Canonical(y, true)
	return validA && validB && bytes.Equal(keyA, keyB)
}

// ValidateResponse checks ECS against the actual upstream query.
func ValidateResponse(queryOpt, responseOpt *dns.OPT) bool {
	_, valid := ValidatedResponse(queryOpt, responseOpt)
	return valid
}

// ValidatedResponse returns the ECS in a valid upstream response, if present.
func ValidatedResponse(queryOpt, responseOpt *dns.OPT) (*dns.EDNS0_SUBNET, bool) {
	response, valid := SingleOption(responseOpt)
	if !valid {
		return nil, false
	}
	query, valid := SingleOption(queryOpt)
	if !valid {
		return nil, false
	}
	if query == nil {
		return nil, response == nil
	}
	q, qValid := Canonical(query, true)
	if !qValid || response == nil {
		return nil, qValid
	}
	r, rValid := Canonical(response, false)
	if !rValid || !bytes.Equal(q, r) {
		return nil, false
	}
	return response, true
}
