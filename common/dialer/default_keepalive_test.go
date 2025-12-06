package dialer

import (
	"net"
	"net/netip"
	"testing"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"

	"github.com/stretchr/testify/require"
)

func TestNewDefaultTCPKeepAliveConfig(t *testing.T) {
	t.Parallel()

	t.Run("explicit values and local bind addresses", func(t *testing.T) {
		t.Parallel()
		d, err := NewDefault(t.Context(), option.DialerOptions{
			AbstractDialerOptions: option.AbstractDialerOptions{
				TCPKeepAlive:         badoption.Duration(30 * time.Second),
				TCPKeepAliveInterval: badoption.Duration(10 * time.Second),
				TCPKeepAliveCount:    5,
				Inet4BindAddress:     new(badoption.Addr(netip.MustParseAddr("127.0.0.1"))),
				Inet6BindAddress:     new(badoption.Addr(netip.MustParseAddr("::1"))),
			},
		})
		require.NoError(t, err)

		expected := net.KeepAliveConfig{
			Enable:   true,
			Idle:     30 * time.Second,
			Interval: 10 * time.Second,
			Count:    5,
		}
		require.Equal(t, expected, d.dialer4.KeepAliveConfig)
		require.Equal(t, expected, d.dialer6.KeepAliveConfig)
		require.Equal(t, &net.TCPAddr{IP: netip.MustParseAddr("127.0.0.1").AsSlice()}, d.dialer4.LocalAddr)
		require.Equal(t, &net.TCPAddr{IP: netip.MustParseAddr("::1").AsSlice()}, d.dialer6.LocalAddr)
	})

	t.Run("defaults and negative count clamped", func(t *testing.T) {
		t.Parallel()
		d, err := NewDefault(t.Context(), option.DialerOptions{
			AbstractDialerOptions: option.AbstractDialerOptions{
				TCPKeepAliveCount: -3,
			},
		})
		require.NoError(t, err)

		expected := net.KeepAliveConfig{
			Enable:   true,
			Idle:     C.TCPKeepAliveInitial,
			Interval: C.TCPKeepAliveInterval,
			Count:    0,
		}
		require.Equal(t, expected, d.dialer4.KeepAliveConfig)
		require.Equal(t, expected, d.dialer6.KeepAliveConfig)
	})

	t.Run("system defaults", func(t *testing.T) {
		t.Parallel()
		d, err := NewDefault(t.Context(), option.DialerOptions{
			AbstractDialerOptions: option.AbstractDialerOptions{
				TCPKeepAliveSystemDefaults: true,
				TCPKeepAliveCount:          9,
			},
		})
		require.NoError(t, err)

		expected := net.KeepAliveConfig{
			Enable:   true,
			Idle:     -1,
			Interval: -1,
			Count:    -1,
		}
		require.Equal(t, expected, d.dialer4.KeepAliveConfig)
		require.Equal(t, expected, d.dialer6.KeepAliveConfig)
	})

	t.Run("disabled", func(t *testing.T) {
		t.Parallel()
		d, err := NewDefault(t.Context(), option.DialerOptions{
			AbstractDialerOptions: option.AbstractDialerOptions{
				DisableTCPKeepAlive:  true,
				TCPKeepAlive:         badoption.Duration(30 * time.Second),
				TCPKeepAliveInterval: badoption.Duration(10 * time.Second),
				TCPKeepAliveCount:    5,
			},
		})
		require.NoError(t, err)

		require.Equal(t, time.Duration(-1), d.dialer4.KeepAlive)
		require.Equal(t, time.Duration(-1), d.dialer6.KeepAlive)
		require.False(t, d.dialer4.KeepAliveConfig.Enable)
		require.False(t, d.dialer6.KeepAliveConfig.Enable)
	})
}
