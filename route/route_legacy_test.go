package route

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/uot"
	"github.com/sagernet/sing/protocol/socks"

	"github.com/stretchr/testify/require"
)

func TestRoutePacketConnectionReturnsOnRouteFailure(t *testing.T) {
	router := &Router{
		ctx:          context.Background(),
		logger:       logger.NOP(),
		dnsTransport: &legacyRouteDNSTransportManager{},
		outbound:     &legacyRouteOutboundManager{defaultOutbound: &legacyRouteTCPOutbound{}},
	}
	conn := &legacyRoutePacketConn{}
	done := make(chan error, 1)
	go func() {
		done <- router.RoutePacketConnection(context.Background(), conn, adapter.InboundContext{
			Destination: M.ParseSocksaddr("example.com:443"),
			Domain:      "example.com",
		})
	}()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("RoutePacketConnection blocked after route failure")
	}
	require.True(t, conn.closed.Load())
}

type legacyRouteDNSTransportManager struct{ adapter.DNSTransportManager }

func (*legacyRouteDNSTransportManager) FakeIP() adapter.FakeIPTransport { return nil }

type legacyRouteOutboundManager struct {
	adapter.OutboundManager
	defaultOutbound adapter.Outbound
}

func (m *legacyRouteOutboundManager) Default() adapter.Outbound { return m.defaultOutbound }

type legacyRouteTCPOutbound struct{ adapter.Outbound }

func (*legacyRouteTCPOutbound) Tag() string { return "tcp-only" }

func (*legacyRouteTCPOutbound) Network() []string { return []string{N.NetworkTCP} }

type legacyRoutePacketConn struct {
	N.PacketConn
	closed atomic.Bool
}

func (c *legacyRoutePacketConn) Close() error {
	c.closed.Store(true)
	return nil
}

func TestHijackDNSPacketClosesAndNotifiesOnce(t *testing.T) {
	t.Parallel()

	handshakeErr := errors.New("handshake failed")
	cases := []struct {
		name         string
		viaRule      bool
		useWaiter    bool
		handshakeErr error
		payload      []byte
		readErr      error
		wantErr      bool
	}{
		{
			name:         "tun_handshake_failure",
			handshakeErr: handshakeErr,
			wantErr:      true,
		},
		{
			name:         "rule_handshake_failure",
			viaRule:      true,
			handshakeErr: handshakeErr,
			wantErr:      true,
		},
		{
			name:    "tun_unpack_error_read_packet",
			payload: []byte{0x00},
			wantErr: true,
		},
		{
			name:      "rule_unpack_error_packet_session",
			viaRule:   true,
			useWaiter: true,
			payload:   []byte{0x00},
			wantErr:   true,
		},
		{
			name:    "tun_normal_eof",
			readErr: io.EOF,
			wantErr: true,
		},
		{
			name:      "rule_normal_eof_packet_session",
			viaRule:   true,
			useWaiter: true,
			readErr:   io.EOF,
			wantErr:   true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			router := &Router{
				ctx:          t.Context(),
				logger:       logger.NOP(),
				dnsTransport: &legacyRouteDNSTransportManager{},
			}
			var metadata adapter.InboundContext
			if tc.viaRule {
				router.rules = []adapter.Rule{&stubHijackDNSRule{}}
				metadata = adapter.InboundContext{
					Destination: M.ParseSocksaddr("1.1.1.1:53"),
					Domain:      "dns.example",
				}
			} else {
				metadata = adapter.InboundContext{
					InboundType: C.TypeTun,
					Protocol:    C.ProtocolDNS,
					Destination: M.ParseSocksaddr("1.1.1.1:53"),
				}
			}

			base := &hijackDNSPacketTestConn{
				handshakeErr: tc.handshakeErr,
				payload:      tc.payload,
				readErr:      tc.readErr,
			}
			var (
				conn       N.PacketConn = base
				waiterConn *hijackDNSPacketWaiterTestConn
			)
			if tc.useWaiter {
				waiterConn = &hijackDNSPacketWaiterTestConn{hijackDNSPacketTestConn: base}
				conn = waiterConn
			}

			var (
				onCloseCalls atomic.Int32
				gotErr       error
			)
			router.RoutePacketConnectionEx(t.Context(), conn, metadata, func(err error) {
				onCloseCalls.Add(1)
				gotErr = err
			})

			require.EqualValues(t, 1, base.closes.Load(), "conn.Close() count")
			require.EqualValues(t, 1, onCloseCalls.Load(), "onClose count")
			if waiterConn != nil && tc.handshakeErr == nil {
				require.True(t, waiterConn.waiterUsed.Load(), "expected packet session read waiter path")
			}
			if tc.wantErr {
				require.Error(t, gotErr)
			}
			if tc.handshakeErr != nil {
				require.ErrorIs(t, gotErr, tc.handshakeErr)
			}
		})
	}

	t.Run("handshake_failure_reporter_error", func(t *testing.T) {
		t.Parallel()

		router := &Router{
			ctx:          t.Context(),
			logger:       logger.NOP(),
			dnsTransport: &legacyRouteDNSTransportManager{},
			rules:        []adapter.Rule{&stubHijackDNSRule{}},
		}
		failureReportErr := errors.New("write handshake failure failed")
		conn := &hijackDNSPacketFailureReporterConn{
			hijackDNSPacketTestConn: &hijackDNSPacketTestConn{
				handshakeErr: handshakeErr,
			},
			handshakeFailureErr: failureReportErr,
		}

		var (
			onCloseCalls atomic.Int32
			gotErr       error
		)
		router.RoutePacketConnectionEx(t.Context(), conn, adapter.InboundContext{
			Destination: M.ParseSocksaddr("1.1.1.1:53"),
			Domain:      "dns.example",
		}, func(err error) {
			onCloseCalls.Add(1)
			gotErr = err
		})

		require.EqualValues(t, 1, conn.handshakeFailureCalls.Load(), "HandshakeFailure count")
		require.EqualValues(t, 1, conn.closes.Load(), "conn.Close() count")
		require.EqualValues(t, 1, onCloseCalls.Load(), "onClose count")
		require.ErrorIs(t, gotErr, handshakeErr)
		require.ErrorIs(t, gotErr, failureReportErr)
	})

	t.Run("uot_socks5_lazy_conn_write_failure", func(t *testing.T) {
		t.Parallel()

		router := &Router{
			ctx:          t.Context(),
			logger:       logger.NOP(),
			dnsTransport: &legacyRouteDNSTransportManager{},
			rules:        []adapter.Rule{&stubHijackDNSRule{}},
		}
		rawConn := &writeFailCountingNetConn{writeErr: io.ErrClosedPipe}
		lazyConn := socks.NewLazyConn(rawConn, 5)
		uotConn := uot.NewConn(lazyConn, uot.Request{
			IsConnect:   true,
			Destination: M.ParseSocksaddr("1.1.1.1:53"),
		})

		var (
			onCloseCalls atomic.Int32
			gotErr       error
		)
		router.RoutePacketConnectionEx(t.Context(), uotConn, adapter.InboundContext{
			Destination: M.ParseSocksaddr("1.1.1.1:53"),
			Domain:      "dns.example",
		}, func(err error) {
			onCloseCalls.Add(1)
			gotErr = err
		})

		require.EqualValues(t, 1, rawConn.closes.Load(), "underlying net.Conn.Close() count")
		require.EqualValues(t, 1, onCloseCalls.Load(), "onClose count")
		require.ErrorIs(t, gotErr, io.ErrClosedPipe)
	})
}

type stubHijackDNSRule struct {
	adapter.Rule
}

func (*stubHijackDNSRule) Match(*adapter.InboundContext) bool {
	return true
}

func (*stubHijackDNSRule) Action() adapter.RuleAction {
	return &R.RuleActionHijackDNS{}
}

func (*stubHijackDNSRule) String() string {
	return "hijack-dns"
}

func (*stubHijackDNSRule) Disabled() bool {
	return false
}

type hijackDNSPacketTestConn struct {
	N.PacketConn
	handshakeErr error
	payload      []byte
	readErr      error
	delivered    atomic.Bool
	closes       atomic.Int32
}

func (c *hijackDNSPacketTestConn) PacketConnHandshakeSuccess(net.PacketConn) error {
	return c.handshakeErr
}

func (c *hijackDNSPacketTestConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	if c.delivered.Swap(true) {
		return M.Socksaddr{}, io.EOF
	}
	if c.readErr != nil {
		return M.Socksaddr{}, c.readErr
	}
	_, err := buffer.Write(c.payload)
	return M.ParseSocksaddr("1.1.1.1:53"), err
}

func (c *hijackDNSPacketTestConn) Close() error {
	c.closes.Add(1)
	return nil
}

type hijackDNSPacketWaiterTestConn struct {
	*hijackDNSPacketTestConn
	waiterUsed atomic.Bool
}

var _ N.PacketReadWaitCreator = (*hijackDNSPacketWaiterTestConn)(nil)

func (c *hijackDNSPacketWaiterTestConn) CreateReadWaiter() (N.PacketReadWaiter, bool) {
	c.waiterUsed.Store(true)
	return &hijackDNSPacketTestWaiter{conn: c.hijackDNSPacketTestConn}, true
}

type hijackDNSPacketTestWaiter struct {
	conn *hijackDNSPacketTestConn
}

func (*hijackDNSPacketTestWaiter) InitializeReadWaiter(N.ReadWaitOptions) bool {
	return false
}

func (w *hijackDNSPacketTestWaiter) WaitReadPacket() (*buf.Buffer, M.Socksaddr, error) {
	buffer := buf.NewPacket()
	dest, err := w.conn.ReadPacket(buffer)
	if err != nil {
		buffer.Release()
		return nil, M.Socksaddr{}, err
	}
	return buffer, dest, nil
}

type hijackDNSPacketFailureReporterConn struct {
	*hijackDNSPacketTestConn
	handshakeFailureErr   error
	handshakeFailureCalls atomic.Int32
}

func (c *hijackDNSPacketFailureReporterConn) HandshakeFailure(error) error {
	c.handshakeFailureCalls.Add(1)
	return c.handshakeFailureErr
}

type writeFailCountingNetConn struct {
	net.Conn
	writeErr error
	closes   atomic.Int32
}

func (c *writeFailCountingNetConn) Write([]byte) (int, error) {
	return 0, c.writeErr
}

func (c *writeFailCountingNetConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1080}
}

func (c *writeFailCountingNetConn) Close() error {
	c.closes.Add(1)
	return nil
}
