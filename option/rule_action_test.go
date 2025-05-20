package option

import (
	"context"
	"testing"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common/json"

	"github.com/stretchr/testify/require"
)

func TestDNSRuleActionRespondUnmarshalJSON(t *testing.T) {
	t.Parallel()

	var action DNSRuleAction
	err := json.UnmarshalContext(context.Background(), []byte(`{"action":"respond"}`), &action)
	require.NoError(t, err)
	require.Equal(t, C.RuleActionTypeRespond, action.Action)
	require.Equal(t, DNSRouteActionOptions{}, action.RouteOptions)
}

func TestDNSRuleActionRespondRejectsUnknownFields(t *testing.T) {
	t.Parallel()

	var action DNSRuleAction
	err := json.UnmarshalContext(context.Background(), []byte(`{"action":"respond","disable_cache":true}`), &action)
	require.ErrorContains(t, err, "unknown field")
}

func TestDNSRuleActionRejectStrictValidation(t *testing.T) {
	t.Parallel()

	t.Run("valid_rcode_name_and_roundtrip", func(t *testing.T) {
		var action DNSRuleAction
		err := json.UnmarshalContext(context.Background(), []byte(`{"action":"reject","rcode":"NXDOMAIN"}`), &action)
		require.NoError(t, err)
		require.Equal(t, C.RuleActionTypeReject, action.Action)
		require.NotNil(t, action.DNSRejectOptions.Rcode)
		require.Equal(t, DNSRejectRCode(3), *action.DNSRejectOptions.Rcode)
		encoded, err := json.MarshalContext(context.Background(), action)
		require.NoError(t, err)
		var decoded DNSRuleAction
		require.NoError(t, json.UnmarshalContext(context.Background(), encoded, &decoded))
		require.Equal(t, action, decoded)
	})

	t.Run("valid_rcode_number_with_race", func(t *testing.T) {
		var action DNSRuleAction
		err := json.UnmarshalContext(context.Background(), []byte(`{"action":"reject","rcode":3,"race":true}`), &action)
		require.NoError(t, err)
		require.True(t, action.Race)
		require.NotNil(t, action.DNSRejectOptions.Rcode)
		require.Equal(t, DNSRejectRCode(3), *action.DNSRejectOptions.Rcode)
	})

	t.Run("rejects_unknown_field", func(t *testing.T) {
		var action DNSRuleAction
		err := json.UnmarshalContext(context.Background(), []byte(`{"action":"reject","rcdoe":3}`), &action)
		require.ErrorContains(t, err, "unknown field")
	})

	t.Run("route_reject_disallows_rcode", func(t *testing.T) {
		var action RuleAction
		err := json.UnmarshalContext(context.Background(), []byte(`{"action":"reject","rcode":"NXDOMAIN"}`), &action)
		require.ErrorContains(t, err, "unknown field")
	})

	t.Run("dns_reject_disallows_reply_and_drop_with_no_drop", func(t *testing.T) {
		var action DNSRuleAction
		err := json.UnmarshalContext(context.Background(), []byte(`{"action":"reject","method":"reply"}`), &action)
		require.ErrorContains(t, err, "unknown reject method")

		err = json.UnmarshalContext(context.Background(), []byte(`{"action":"reject","method":"drop","no_drop":true}`), &action)
		require.ErrorContains(t, err, "no_drop")
	})

	t.Run("rcode_out_of_range", func(t *testing.T) {
		for _, payload := range []string{`{"action":"reject","rcode":-2}`, `{"action":"reject","rcode":4096}`} {
			var action DNSRuleAction
			require.Error(t, json.UnmarshalContext(context.Background(), []byte(payload), &action), payload)
		}
	})
}
