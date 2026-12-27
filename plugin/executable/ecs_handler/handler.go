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

package ecs_handler

import (
	"context"
	"strings"

	"github.com/IrineSistiana/mosdns/v5/coremain"
	"github.com/IrineSistiana/mosdns/v5/pkg/ecs"
	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/sequence"
)

const PluginType = "ecs_handler"

func init() {
	coremain.RegNewPluginFunc(PluginType, Init, func() any { return new(Args) })

	// Compatible for old ecs plugin
	// TODO: Remove this in mosdns v6, probably.
	sequence.MustRegExecQuickSetup("ecs", QuickSetupOldECS)
}

var _ sequence.RecursiveExecutable = (*ECSHandler)(nil)

type Args = ecs.Args

type ECSHandler struct {
	handler *ecs.Handler
	manager *coremain.Mosdns
}

func NewHandler(args Args) (*ECSHandler, error) {
	handler, err := ecs.NewHandler(args)
	if err != nil {
		return nil, err
	}
	return &ECSHandler{handler: handler}, nil
}

func Init(bp *coremain.BP, args any) (any, error) {
	a := *args.(*Args)
	handler, err := NewHandler(a)
	if err == nil && bp != nil {
		handler.manager = bp.M()
		bp.M().RegisterECSHandler(bp.Tag(), a)
	}
	return handler, err
}

// Exec tries to append ECS to qCtx.Q().
func (e *ECSHandler) Exec(ctx context.Context, qCtx *query_context.Context, next sequence.ChainWalker) error {
	forwarded := e.addECS(qCtx)
	err := next.ExecNext(ctx, qCtx)
	if err != nil {
		return err
	}

	if forwarded {
		qCtx.EchoClientECS(e.manager != nil && e.manager.ForwardECSPolicy() != nil)
	}
	return nil
}

func (e *ECSHandler) addECS(qCtx *query_context.Context) bool {
	opt := qCtx.QOpt()
	option, forwarded := e.handler.Select(opt, qCtx.ClientOpt(), qCtx.QQuestion().Qclass, qCtx.ServerMeta.ClientAddr)
	if option != nil {
		if forwarded {
			subnet, valid := ecs.ValidatedQuery(qCtx.ClientOpt())
			if !valid || subnet == nil {
				return false
			}
			option = ecs.CloneSubnet(subnet)
		}
		opt.Option = append(opt.Option, option)
	}
	return forwarded
}

// QuickSetup format:
// old: [ip/mask] [ip/mask]
// new: [ip]
// Note: only the first ip will be used as preset address, the second one
// will be ignored. The mask value will be ignored.
func QuickSetupOldECS(bq sequence.BQ, s string) (any, error) {
	a := Args{}
	fs := strings.Fields(s)
	if len(fs) > 0 {
		var foundMask bool
		a.Preset, _, foundMask = strings.Cut(fs[0], "/")
		if foundMask {
			bq.L().Warn("ip mask value is deprecated and will be ignored. The default value (24/48) will be used")
		}
		if len(fs) > 1 {
			bq.L().Warn("Dual-stack ecs is deprecated. Only the first ip will be used as preset ecs address. Others will be simply ignored")
		}
	}
	handler, err := NewHandler(a)
	if err == nil && bq != nil && bq.M() != nil {
		handler.manager = bq.M()
		bq.M().RegisterECSHandler("quick ecs", a)
	}
	return handler, err
}
