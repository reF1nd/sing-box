package dialer

import (
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"

	"github.com/stretchr/testify/require"
)

func TestDefaultDialerBindPreservesTCPKeepAliveConfig(t *testing.T) {
	t.Parallel()
	testCases := []struct {
		name       string
		options    option.DialerOptions
		wantEnable bool
		wantIdle   time.Duration
		wantIntvl  time.Duration
		wantCount  int
	}{
		{
			name: "explicit_count_and_intervals",
			options: option.DialerOptions{
				AbstractDialerOptions: option.AbstractDialerOptions{
					TCPKeepAlive:         badoption.Duration(30 * time.Second),
					TCPKeepAliveInterval: badoption.Duration(10 * time.Second),
					TCPKeepAliveCount:    5,
				},
			},
			wantEnable: true,
			wantIdle:   30 * time.Second,
			wantIntvl:  10 * time.Second,
			wantCount:  5,
		},
		{
			name: "system_defaults",
			options: option.DialerOptions{
				AbstractDialerOptions: option.AbstractDialerOptions{
					TCPKeepAliveSystemDefaults: true,
				},
			},
			wantEnable: true,
			wantIdle:   -1,
			wantIntvl:  -1,
			wantCount:  -1,
		},
		{
			name: "disabled",
			options: option.DialerOptions{
				AbstractDialerOptions: option.AbstractDialerOptions{
					DisableTCPKeepAlive: true,
					TCPKeepAliveCount:   7,
				},
			},
			wantEnable: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			d, err := NewDefault(t.Context(), tc.options)
			require.NoError(t, err)
			bound, ok := d.Bind("eth0", 2, netip.MustParseAddr("192.0.2.10")).(*DefaultDialer)
			require.True(t, ok)
			require.Equal(t, tc.wantEnable, bound.dialer.KeepAliveConfig.Enable)
			if tc.wantEnable {
				require.Equal(t, tc.wantIdle, bound.dialer.KeepAliveConfig.Idle)
				require.Equal(t, tc.wantIntvl, bound.dialer.KeepAliveConfig.Interval)
				require.Equal(t, tc.wantCount, bound.dialer.KeepAliveConfig.Count)
			} else {
				require.Equal(t, time.Duration(-1), bound.dialer.KeepAlive)
			}
		})
	}
}
