//go:build with_ebpf && ebpf_integration && linux

package ebpf

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	commonEBPF "github.com/CHIZI-0618/sing-ebpf"
	"github.com/sagernet/netlink"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// Observe the actual listener before the batch handler reuses its source slice.
type ingressProbe struct {
	tcListenerHandler
	epoch                     time.Time
	echo                      atomic.Bool
	done                      chan ingressSample
	stop                      chan struct{}
	batches, groups, sessions atomic.Uint64
	firstOOB                  atomic.Pointer[[]byte]
}

type ingressSample struct {
	sequence            uint32
	source, destination netip.AddrPort
	size                int
	received            time.Time
	dispatch            time.Duration
	err                 error
}

func (p *ingressProbe) NewOOBPacketBatch(buffers []*buf.Buffer, oobs [][]byte, sources []M.Socksaddr) {
	if len(oobs) > 0 && p.firstOOB.Load() == nil {
		first := slices.Clone(oobs[0])
		p.firstOOB.Store(&first)
	}
	// Stamp the batch once. This interval includes assignment processing,
	// NAT enqueue and wakeup, up to the consumer reading the datagram.
	stamp := uint64(time.Since(p.epoch))
	var groups, sessions uint64
	for j, source := range sources {
		if buffers[j].Len() >= 12 {
			binary.BigEndian.PutUint64(buffers[j].Bytes()[4:], stamp)
		}
		if j == 0 || source != sources[j-1] {
			groups++
			if !slices.Contains(sources[:j], source) {
				sessions++
			}
		}
	}
	p.batches.Add(1)
	p.groups.Add(groups)
	p.sessions.Add(sessions)
	p.tcListenerHandler.NewOOBPacketBatch(buffers, oobs, sources)
}

func (p *ingressProbe) NewPacketConnectionEx(_ context.Context, conn N.PacketConn, source, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	for {
		b, d, err := conn.(*udpNATConn).WaitReadPacket()
		if err != nil {
			return
		}
		sample := ingressSample{source: source.AddrPort(), destination: d.AddrPort(), size: b.Len(), received: time.Now()}
		if b.Len() >= 12 {
			sample.dispatch = sample.received.Sub(p.epoch) - time.Duration(binary.BigEndian.Uint64(b.Bytes()[4:]))
			sample.sequence = binary.BigEndian.Uint32(b.Bytes())
		}
		if p.echo.Load() {
			sample.err = conn.WritePacket(b, d)
		} else {
			b.Release()
		}
		select {
		case p.done <- sample:
		case <-p.stop:
			return
		}
	}
}

func ingressCheck(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// All links, routes and sockets are created in temporary network namespaces.
// The client sockets retain their namespace after the test thread returns.
func setupIngress(t testing.TB, shared, v6 bool, count int) (*ingressProbe, []*net.UDPConn, netip.Addr) {
	t.Helper()
	if os.Getenv("SING_EBPF_INTEGRATION") != "1" {
		t.Skip("requires isolated network and BPF privileges")
	}
	runtime.LockOSThread()
	original, err := netns.Get()
	if err != nil {
		runtime.UnlockOSThread()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		defer original.Close()
		ingressCheck(t, netns.Set(original))
		runtime.UnlockOSThread()
	})
	host, err := netns.New()
	ingressCheck(t, err)
	t.Cleanup(func() { host.Close() })
	lo, err := netlink.LinkByName("lo")
	ingressCheck(t, err)
	ingressCheck(t, netlink.LinkSetUp(lo))
	ingressCheck(t, netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "sbin0"}, PeerName: "sbin1"}))
	a, err := netlink.LinkByName("sbin0")
	ingressCheck(t, err)
	b, err := netlink.LinkByName("sbin1")
	ingressCheck(t, err)
	ingressCheck(t, netlink.LinkSetUp(a))
	link, mac := a, b.Attrs().HardwareAddr
	if shared {
		peer, err := netns.New()
		ingressCheck(t, err)
		t.Cleanup(func() { peer.Close() })
		ingressCheck(t, netns.Set(host))
		ingressCheck(t, netlink.LinkSetNsFd(b, int(peer)))
		ingressCheck(t, netns.Set(peer))
		link, err = netlink.LinkByName("sbin1")
		ingressCheck(t, err)
		mac = a.Attrs().HardwareAddr
		ingressCheck(t, netlink.LinkSetUp(link))
	} else {
		ingressCheck(t, netlink.LinkSetUp(b))
	}
	family, network, local, remote := unix.AF_INET, "udp4", "192.0.2.2/24", "203.0.113.10"
	if v6 {
		family, network, local, remote = unix.AF_INET6, "udp6", "fd00:1::2/64", "2001:db8:2::10"
	}
	addr, err := netlink.ParseAddr(local)
	ingressCheck(t, err)
	addr.Flags = unix.IFA_F_NODAD
	ingressCheck(t, netlink.AddrAdd(link, addr))
	dest := netip.MustParseAddr(remote)
	ip := net.IP(dest.AsSlice())
	ingressCheck(t, netlink.RouteAdd(&netlink.Route{LinkIndex: link.Attrs().Index, Family: family, Dst: &net.IPNet{IP: ip, Mask: net.CIDRMask(dest.BitLen(), dest.BitLen())}, Scope: netlink.SCOPE_LINK}))
	ingressCheck(t, netlink.NeighSet(&netlink.Neigh{LinkIndex: link.Attrs().Index, Family: family, IP: ip, HardwareAddr: mac, State: netlink.NUD_PERMANENT}))
	clients := make([]*net.UDPConn, count)
	for j := range clients {
		c, err := net.ListenUDP(network, &net.UDPAddr{IP: addr.IP})
		ingressCheck(t, err)
		clients[j] = c
		t.Cleanup(func() { c.Close() })
	}
	ingressCheck(t, netns.Set(host))
	i := &Inbound{ctx: context.Background(), logger: log.NewNOPFactory().Logger()}
	i.tcAssignmentWake = make(chan struct{}, 1)
	i.tcNamespace, err = newTCNamespace()
	ingressCheck(t, err)
	t.Cleanup(func() { i.tcNamespace.Close() })
	p := &ingressProbe{epoch: time.Now(), tcListenerHandler: tcListenerHandler{i}, done: make(chan ingressSample, 128), stop: make(chan struct{})}
	i.udpNat = newUDPNATService(p, i.preparePacketConnection, time.Minute)
	var backend *commonEBPF.TCBackend
	var plane tcRuntime
	t.Cleanup(func() {
		close(p.stop)
		if err := i.tcListeners.close(); err != nil {
			t.Error(err)
		}
		i.udpNat.Close()
		i.udpReplySockets.close()
		if plane != nil {
			if err := plane.Close(); err != nil {
				t.Error(err)
			}
		}
		if backend != nil {
			backend.Close()
		}
	})
	ingressCheck(t, i.tcListeners.start(false, true, !v6, v6, func(network string, ipv6 bool, port uint16) *listener.Listener {
		return i.newInternalListenerInNamespace(p, network, ipv6, port, i.tcNamespace.Path())
	}))
	policy, err := commonEBPF.CompileActionPolicy(commonEBPF.ActionPolicy{
		Local:  commonEBPF.ActionScope{Default: commonEBPF.DecisionIntercept},
		Shared: commonEBPF.ActionScope{Default: commonEBPF.DecisionIntercept},
	})
	ingressCheck(t, err)
	backend, err = commonEBPF.PrepareTC(commonEBPF.TCConfig{
		ListenerPort:       i.tcListeners.selectedPort(),
		EnableLocal:        !shared,
		EnableShared:       shared,
		EnableIPv4:         !v6,
		EnableSharedIPv6:   shared && v6,
		EnableLocalIPv6:    !shared && v6,
		EnableUDP:          true,
		Policy:             policy,
		AssignmentCapacity: 8192,
	})
	ingressCheck(t, err)

	ingressCheck(t, i.tcListeners.registerTCListeners(backend))
	config := tcRuntimeConfig{Namespace: i.tcNamespace, IPv6Enabled: v6, Priority: 2, LocalInterface: "sbin0"}
	if shared {
		config.LocalInterface = ""
		config.SharedInterfaces = []string{"sbin0"}
	}
	plane, err = newTCRuntime(backend, config)
	ingressCheck(t, err)
	i.tcDataPlaneAccess.Lock()
	i.tcDataPlane = plane
	i.tcDataPlaneAccess.Unlock()
	ingressCheck(t, backend.Enable())
	i.startTCAssignmentJanitor()
	t.Cleanup(i.stopTCAssignmentJanitor)
	return p, clients, dest
}

func (p *ingressProbe) run(t testing.TB, clients []*net.UDPConn, dest netip.Addr, ports, size, n int) {
	echo := p.echo.Load()
	data := make([]byte, size)
	reply := make([]byte, size+1)
	if echo {
		deadline := time.Now().Add(15 * time.Second)
		for _, c := range clients {
			ingressCheck(t, c.SetReadDeadline(deadline))
		}
	}
	sent := make([]time.Time, n)
	dispatch := make([]time.Duration, n)
	elapsed := make([]time.Duration, n)
	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()
	batches, groups, sessions := p.batches.Load(), p.groups.Load(), p.sessions.Load()
	var before, after unix.Rusage
	ingressCheck(t, unix.Getrusage(unix.RUSAGE_SELF, &before))
	start := time.Now()
	for base := 0; base < n; base += 32 {
		end := min(base+32, n)
		for j := base; j < end; j++ {
			binary.BigEndian.PutUint32(data, uint32(j))
			sent[j] = time.Now()
			client := clients[j%len(clients)]
			var err error
			if client.RemoteAddr() == nil {
				_, err = client.WriteToUDPAddrPort(data, netip.AddrPortFrom(dest, uint16(9000+j%ports)))
			} else {
				_, err = client.Write(data)
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		for j := base; j < end; j++ {
			select {
			case s := <-p.done:
				if s.err != nil {
					t.Fatal(s.err)
				}
				id := int(s.sequence)
				if id < base || id >= end || elapsed[id] != 0 || s.size != size || s.destination != netip.AddrPortFrom(dest, uint16(9000+id%ports)) || s.source != clients[id%len(clients)].LocalAddr().(*net.UDPAddr).AddrPort() {
					t.Fatalf("unexpected datagram %+v in [%d,%d)", s, base, end)
				}
				dispatch[id] = s.dispatch
				if echo {
					n, from, err := clients[id%len(clients)].ReadFromUDPAddrPort(reply)
					ingressCheck(t, err)
					if n != size || from != s.destination || binary.BigEndian.Uint32(reply) != s.sequence {
						t.Fatalf("wrong echo for %d from %s", id, from)
					}
					s.received = time.Now()
				}
				elapsed[id] = s.received.Sub(sent[id])
			case <-timer.C:
				t.Fatalf("timeout at %d: %+v %+v", j, p.inbound.tcListeners.udpReadDiagnostics("tc"), p.inbound.udpNat.diagnostics())
			}
		}
	}
	duration := time.Since(start)
	ingressCheck(t, unix.Getrusage(unix.RUSAGE_SELF, &after))
	cpu := after.Utime.Nano() + after.Stime.Nano() - before.Utime.Nano() - before.Stime.Nano()
	slices.Sort(elapsed)
	slices.Sort(dispatch)
	t.Logf("echo=%t flows=%d ports=%d bytes=%d n=%d pps=%.0f p50=%s p95=%s p99=%s batches=%d groups=%d sessions=%d cpu_ns_per_packet=%d maxrss_kib=%d dispatch_p50=%s dispatch_p95=%s dispatch_p99=%s", echo, len(clients), ports, size, n, float64(n)/duration.Seconds(), elapsed[n/2], elapsed[n*95/100], elapsed[n*99/100], p.batches.Load()-batches, p.groups.Load()-groups, p.sessions.Load()-sessions, cpu/int64(n), after.Maxrss, dispatch[n/2], dispatch[n*95/100], dispatch[n*99/100])
}

// No production route or outbound runs here. Echo goes back through the
// actual NAT writer, private reply socket and kernel return path.
func TestTCUDPIngress(t *testing.T) {
	for _, shared := range []bool{false, true} {
		for _, v6 := range []bool{false, true} {
			t.Run(fmt.Sprintf("shared=%t/v6=%t", shared, v6), func(t *testing.T) {
				p, clients, dest := setupIngress(t, shared, v6, 128)
				p.run(t, clients, dest, 1, 64, 128)
				for _, size := range []int{64, 512, 1200} {
					for _, flows := range []int{1, 2, 8, 32, 128} {
						p.run(t, clients[:flows], dest, 1, size, 4096)
					}
					p.run(t, clients[:1], dest, 8, size, 4096)
				}
				p.echo.Store(true)
				for _, flows := range []int{1, 32} {
					p.run(t, clients[:flows], dest, 1, 512, 2048)
				}
				stats := p.inbound.udpNat.diagnostics()
				if stats.QueueDrops != 0 || stats.QueueBytes != 0 || stats.CreatedSessions != 128 || stats.WritePackets != 4096 {
					t.Fatalf("unexpected NAT totals: %+v", stats)
				}
				t.Logf("listener=%+v nat=%+v", p.inbound.tcListeners.udpReadDiagnostics("tc"), stats)
			})
		}
	}
}

// Set SING_EBPF_IDLE to a duration longer than the watchdog interval.
// Run each case in a separate process for CPU and RSS accounting.
func TestTCUDPIdle(t *testing.T) {
	duration, err := time.ParseDuration(os.Getenv("SING_EBPF_IDLE"))
	if err != nil || duration <= 0 {
		t.Skip("set SING_EBPF_IDLE to sample maintenance")
	}
	for _, mode := range []string{"idle", "silent", "keepalive", "burst"} {
		t.Run(mode, func(t *testing.T) {
			p, clients, dest := setupIngress(t, false, false, 32)
			i := p.inbound
			switch mode {
			case "burst":
				p.run(t, clients, dest, 1, 512, 4096)
			case "silent", "keepalive":
				p.run(t, clients[:1], dest, 1, 64, 1)
			}
			deadline := time.NewTimer(duration)
			defer deadline.Stop()
			var keepalive <-chan time.Time
			if mode == "keepalive" {
				tick := time.NewTicker(15 * time.Second)
				defer tick.Stop()
				keepalive = tick.C
			}
			for {
				select {
				case <-deadline.C:
					t.Logf("elapsed=%s runs=%d scanned=%d removed=%d return_scanned=%d return_removed=%d partial=%d sessions=%d", duration, i.tcAssignmentSweepRuns.Load(), i.tcAssignmentSweepScanned.Load(), i.tcAssignmentSweepRemoved.Load(), i.tcReturnSweepScanned.Load(), i.tcReturnSweepRemoved.Load(), i.tcAssignmentSweepPartial.Load(), i.udpNat.diagnostics().ActiveSessions)
					return
				case <-keepalive:
					p.run(t, clients[:1], dest, 1, 64, 1)
				}
			}
		})
	}
}

// Replay captured control data against live assignments. Each iteration
// includes the original-destination decoder and a real BPF map lookup.
func BenchmarkTCUDPPrepare(b *testing.B) {
	p, clients, dest := setupIngress(b, true, false, 128)
	p.run(b, clients, dest, 1, 64, len(clients))
	if p.firstOOB.Load() == nil {
		b.Skip("batch reception unavailable")
	}
	oob := *p.firstOOB.Load()
	sources := make([]M.Socksaddr, len(clients))
	for j, c := range clients {
		sources[j] = M.SocksaddrFromNet(c.LocalAddr())
	}
	backend := p.inbound.tcBackend()
	for _, n := range []int{1, 2, 4, 8, 32, 128} {
		b.Run(fmt.Sprintf("flows=%d", n), func(b *testing.B) {
			b.ReportAllocs()
			j := 0
			for b.Loop() {
				if _, _, ok := p.inbound.prepareTCPacket(backend, oob, sources[j%n], false); !ok {
					b.Fatal("missing live binding")
				}
				j++
			}
		})
	}
}

func TestTCUDPBindingRepublication(t *testing.T) {
	p, clients, dest := setupIngress(t, false, false, 1)
	p.echo.Store(true)
	p.run(t, clients, dest, 1, 64, 1)
	i := p.inbound
	backend := i.tcBackend()
	source := clients[0].LocalAddr().(*net.UDPAddr).AddrPort()
	target := netip.AddrPortFrom(dest, 9000)
	old, err := backend.LookupAssignment(commonEBPF.ProtocolUDP, source, target, 0, false)
	ingressCheck(t, err)
	key := udpSessionKey{Source: source, Scope: udpSessionScopeLocalTC, SocketCookie: old.SocketCookie, InterfaceIndex: old.InterfaceIndex}
	state, ok := i.udpClientTable.load(key)
	if !ok {
		t.Fatal("missing session")
	}
	// Install an alias, then receive a packet with that real destination.
	alias := netip.AddrPortFrom(dest, 9001)
	if !i.udpClientTable.setDirectReplyBinding(key, state, alias) {
		t.Fatal("create reply alias")
	}
	p.run(t, clients, dest, 2, 64, 2)
	if binding, ok := state.redirectBinding(alias); !ok || binding.replyAlias || !binding.tcReturn.IsValid() {
		t.Fatal("reply alias did not become a retained assignment")
	}
	released, err := backend.RemoveAssignmentIfMatch(commonEBPF.ProtocolUDP, source, target, 0, old)
	ingressCheck(t, err)
	if !released {
		t.Fatal("failed to retire original assignment")
	}
	p.run(t, clients, dest, 1, 64, 1)
	next, ok := state.redirectBinding(target)
	if !ok || next.tcAssignment.Generation == old.Generation || !next.tcReturn.IsValid() {
		t.Fatal("republished assignment not retained")
	}
	if err = state.bindTCAssignment(backend, source, target, 0, old); !errors.Is(err, commonEBPF.ErrTCAssignmentStale) {
		t.Fatalf("delayed assignment: %v", err)
	}
	current, _ := state.redirectBinding(target)
	if current.tcAssignment != next.tcAssignment || current.tcReturn != next.tcReturn {
		t.Fatal("delayed assignment replaced current binding")
	}
	started := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		close(started)
		for range 256 {
			if err := state.bindTCAssignment(backend, source, target, 0, next.tcAssignment); err != nil {
				return
			}
		}
	}()
	<-started
	i.udpNat.Purge()
	<-done
	if err = state.bindTCAssignment(backend, source, target, 0, old); err == nil {
		t.Fatal("closed state acquired a route")
	}
	p.run(t, clients, dest, 1, 64, 1)
	if replacement, ok := i.udpClientTable.load(key); !ok || replacement == state {
		t.Fatal("old session reused after purge")
	}
}

// Simulate handover entirely in the test namespace. Keep the client fd and
// tuple across the switch so an old assignment cannot pass as a new session.
func TestTCUDPNetworkHandover(t *testing.T) {
	p, clients, dest := setupIngress(t, false, false, 1)
	i := p.inbound
	monitor := &testDefaultInterfaceMonitor{current: &control.Interface{Name: "sbin0"}}
	i.networkManager = &testInterfaceNetworkManager{defaultMonitor: monitor}
	i.ensureNetworkGeneration()
	p.echo.Store(true)
	p.run(t, clients, dest, 1, 64, 1)
	source := clients[0].LocalAddr().(*net.UDPAddr).AddrPort()
	target := netip.AddrPortFrom(dest, 9000)
	lookup := func() (commonEBPF.TCAssignment, error) {
		return i.tcBackend().LookupAssignment(commonEBPF.ProtocolUDP, source, target, 0, false)
	}
	first, err := lookup()
	ingressCheck(t, err)
	link, err := netlink.LinkByName("sbin0")
	ingressCheck(t, err)
	ingressCheck(t, netlink.LinkSetMTU(link, 1400))
	plane := i.tcDataPlaneInstance()
	rule := netlink.NewRule()
	rule.Family = unix.AF_INET
	rule.Priority = 12000
	rule.Table = 200
	ingressCheck(t, netlink.RuleAdd(rule))
	i.notifyTCInterfaceUpdate()
	ingressCheck(t, netlink.RuleDel(rule))
	// Duplicate notifications, a rule-only change and a transient missing
	// default network do not independently own the generation boundary.
	for _, current := range []*control.Interface{monitor.current, monitor.current, nil, {Name: "sbin0", Index: link.Attrs().Index, MTU: 1400}} {
		i.defaultInterfaceUpdated(current, 0)
		i.notifyTCInterfaceUpdate()
	}
	ingressCheck(t, plane.Reconcile("sbin0", nil, nil))
	if i.currentNetworkGeneration() != 1 || i.udpNat.diagnostics().ActiveSessions != 1 {
		t.Fatal("raw topology notifications retired an active session")
	}
	p.run(t, clients, dest, 1, 64, 1)
	i.InterfaceUpdated(context.Background())
	if i.currentNetworkGeneration() != 2 || i.udpNat.diagnostics().ActiveSessions != 0 || i.pendingTCNetworkGenerationValue() != 0 {
		t.Fatal("network generation was not applied")
	}
	if _, err = lookup(); !errors.Is(err, commonEBPF.ErrTCAssignmentStale) && !errors.Is(err, commonEBPF.ErrTCAssignmentNotFound) {
		t.Fatalf("unexpected old assignment lookup after handover: %v", err)
	}
	p.run(t, clients, dest, 1, 64, 1)
	second, err := lookup()
	ingressCheck(t, err)
	if first.SocketCookie == 0 || second.SocketCookie != first.SocketCookie || second.NetworkGeneration != 2 || second.Generation == first.Generation {
		t.Fatalf("invalid transition: %+v -> %+v", first, second)
	}
	if removed, err := i.tcBackend().RemoveAssignmentIfMatch(commonEBPF.ProtocolUDP, source, target, 0, first); err != nil || removed {
		t.Fatalf("old cleanup matched new assignment: removed=%v err=%v", removed, err)
	}
	p.run(t, clients, dest, 1, 64, 1)
}

// A new connected socket may reuse the local endpoint before the old NAT
// session is retired. Its cookie must keep both owners independent.
func TestTCUDPConnectedPortReuse(t *testing.T) {
	p, clients, dest := setupIngress(t, false, false, 1)
	p.echo.Store(true)
	p.run(t, clients, dest, 1, 64, 1)
	local := clients[0].LocalAddr().(*net.UDPAddr)
	remote := net.UDPAddrFromAddrPort(netip.AddrPortFrom(dest, 9000))
	backend := p.inbound.tcBackend()
	lookup := func() commonEBPF.TCAssignment {
		value, err := backend.LookupAssignment(commonEBPF.ProtocolUDP, local.AddrPort(), remote.AddrPort(), 0, false)
		ingressCheck(t, err)
		return value
	}
	previous := lookup()
	ingressCheck(t, clients[0].Close())
	connected, err := net.DialUDP("udp4", local, remote)
	ingressCheck(t, err)
	defer connected.Close()
	p.run(t, []*net.UDPConn{connected}, dest, 1, 64, 1)
	current := lookup()
	if current.SocketCookie == 0 || previous.SocketCookie == current.SocketCookie || previous.Generation == current.Generation || p.inbound.udpNat.diagnostics().ActiveSessions != 2 {
		t.Fatalf("reused stale socket identity: %+v -> %+v", previous, current)
	}
	if removed, err := backend.RemoveAssignmentIfMatch(commonEBPF.ProtocolUDP, local.AddrPort(), remote.AddrPort(), 0, previous); err != nil || removed {
		t.Fatalf("old cleanup affected replacement: removed=%v err=%v", removed, err)
	}
	p.run(t, []*net.UDPConn{connected}, dest, 1, 64, 1)
}
