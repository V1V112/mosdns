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

package forwardedns0opt

import (
	"context"
	"strconv"
	"strings"

	"github.com/IrineSistiana/mosdns/v5/coremain"
	"github.com/IrineSistiana/mosdns/v5/pkg/ecs"
	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/sequence"
	"github.com/miekg/dns"
)

const PluginType = "forward_edns0opt"

func init() {
	sequence.MustRegExecQuickSetup(PluginType, QuickSetup)
}

var _ sequence.RecursiveExecutable = (*forwarder)(nil)

type forwarder struct {
	forwardTypCodes map[uint32]struct{}
	manager         *coremain.Mosdns
}

func (f *forwarder) Exec(ctx context.Context, qCtx *query_context.Context, next sequence.ChainWalker) error {
	qOpt := qCtx.QOpt()
	clientOpt := qCtx.ClientOpt()
	if clientOpt != nil {
		for _, o := range clientOpt.Option {
			if o == nil {
				continue
			}
			if _, ok := f.forwardTypCodes[uint32(o.Option())]; ok {
				if o.Option() == dns.EDNS0SUBNET {
					existing, valid := ecs.SingleOption(qOpt)
					subnet, validClient := ecs.ValidatedQuery(clientOpt)
					if valid && existing == nil && validClient && subnet != nil {
						qOpt.Option = append(qOpt.Option, ecs.CloneSubnet(subnet))
					}
					continue
				}
				qOpt.Option = append(qOpt.Option, o)
			}
		}
	}

	err := next.ExecNext(ctx, qCtx)
	if err != nil {
		return err
	}

	upstreamOpt := qCtx.UpstreamOpt()
	respOpt := qCtx.RespOpt()
	if upstreamOpt != nil && respOpt != nil {
		for _, o := range upstreamOpt.Option {
			if o == nil {
				continue
			}
			if _, ok := f.forwardTypCodes[uint32(o.Option())]; ok {
				if o.Option() == dns.EDNS0SUBNET {
					// Echo only an ECS that validates against the original client.
					// This also covers an earlier plugin having copied the client
					// ECS into QOpt before forward_edns0opt ran.
					qCtx.EchoClientECS(f.manager != nil && f.manager.ForwardECSPolicy() != nil)
					continue
				}
				respOpt.Option = append(respOpt.Option, o)
			}
		}
	}
	return nil
}

// Format: [DNS EDNS0 Option Code] ...
func QuickSetup(bq sequence.BQ, numbers string) (any, error) {
	m := make(map[uint32]struct{})
	for _, s := range strings.Fields(numbers) {
		n, err := strconv.ParseUint(s, 10, 16)
		if err != nil {
			return nil, err
		}
		m[uint32(n)] = struct{}{}
	}
	f := &forwarder{forwardTypCodes: m}
	if _, ok := m[uint32(dns.EDNS0SUBNET)]; ok && bq != nil && bq.M() != nil {
		f.manager = bq.M()
		f.manager.RegisterECSForwarder()
	}
	return f, nil
}
