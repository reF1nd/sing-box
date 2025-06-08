package parser

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

func TestParseBoxSubscriptionFiltersGroupOutbounds(t *testing.T) {
	registry := outbound.NewRegistry()
	outbound.Register[option.VMessOutboundOptions](registry, C.TypeVMess, nil)
	outbound.Register[option.SelectorOutboundOptions](registry, C.TypeSelector, nil)
	outbound.Register[option.URLTestOutboundOptions](registry, C.TypeURLTest, nil)
	outbound.Register[option.LoadBalanceOutboundOptions](registry, C.TypeLoadBalance, nil)
	ctx := service.ContextWith[option.OutboundOptionsRegistry](context.Background(), registry)

	outbounds, _, err := ParseBoxSubscription(ctx, `{"outbounds":[
		{"type":"selector","tag":"select","outbounds":["node-a"]},
		{"type":"urltest","tag":"auto","outbounds":["node-a"]},
		{"type":"loadbalance","tag":"lb","outbounds":["node-a"]},
		{"type":"direct","tag":"direct"},
		{"type":"block","tag":"block"},
		{"type":"dns","tag":"dns-out"},
		{"type":"vmess","tag":"node-a","server":"example.com","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111"}
	]}`)
	require.NoError(t, err)
	require.Len(t, outbounds, 1)
	require.Equal(t, C.TypeVMess, outbounds[0].Type)
	require.Equal(t, "node-a", outbounds[0].Tag)
}
