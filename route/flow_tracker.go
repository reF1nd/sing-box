package route

import (
	"io"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	N "github.com/sagernet/sing/common/network"
)

var (
	_ tun.FlowTracker = (*flowInterrupter)(nil)
	_ tun.FlowTracker = (*flowCloseCallback)(nil)
	_ tun.FlowTracker = (*multiFlowTracker)(nil)
)

type flowCloseCallback struct {
	onClose N.CloseHandlerFunc
}

func (t *flowCloseCallback) AttachFlow(tun.FlowHandle) {}

func (t *flowCloseCallback) CountForward(int) {}

func (t *flowCloseCallback) CountReverse(int) {}

func (t *flowCloseCallback) FlowEstablished() {}

func (t *flowCloseCallback) CloseFlow(tun.FlowCloseReason) {
	t.onClose(nil)
}

type multiFlowTracker struct {
	access   sync.Mutex
	trackers []tun.FlowTracker
}

func (t *multiFlowTracker) AttachFlow(handle tun.FlowHandle) {
	t.access.Lock()
	defer t.access.Unlock()
	for _, tracker := range t.trackers {
		tracker.AttachFlow(handle)
	}
}

func (t *multiFlowTracker) CountForward(n int) {
	for _, tracker := range t.trackers {
		tracker.CountForward(n)
	}
}

func (t *multiFlowTracker) CountReverse(n int) {
	for _, tracker := range t.trackers {
		tracker.CountReverse(n)
	}
}

func (t *multiFlowTracker) FlowEstablished() {
	for _, tracker := range t.trackers {
		tracker.FlowEstablished()
	}
}

func (t *multiFlowTracker) CloseFlow(reason tun.FlowCloseReason) {
	t.access.Lock()
	defer t.access.Unlock()
	for _, tracker := range t.trackers {
		tracker.CloseFlow(reason)
	}
}

type flowAttacher interface {
	AttachFlow(closer io.Closer) func()
}

type flowInterrupter struct {
	groups    []adapter.OutboundGroup
	attachers []flowAttacher
	removers  []func()
	closed    bool
}

func newFlowInterrupter(chain []adapter.Outbound) *flowInterrupter {
	groups := common.FilterIsInstance(chain, func(it adapter.Outbound) (adapter.OutboundGroup, bool) {
		group, isGroup := it.(adapter.OutboundGroup)
		return group, isGroup
	})
	attachers := common.FilterIsInstance(chain, func(it adapter.Outbound) (flowAttacher, bool) {
		attacher, isAttacher := it.(flowAttacher)
		return attacher, isAttacher
	})
	if len(groups) == 0 && len(attachers) == 0 {
		return nil
	}
	return &flowInterrupter{groups: groups, attachers: attachers}
}

type flowCloser struct {
	tun.FlowHandle
}

func (c flowCloser) Close() error {
	c.CloseFlow()
	return nil
}

func (t *flowInterrupter) AttachFlow(handle tun.FlowHandle) {
	if t.closed {
		return
	}
	closer := flowCloser{handle}
	for _, group := range t.groups {
		t.removers = append(t.removers, group.AttachConnection(closer))
	}
	for _, attacher := range t.attachers {
		if remove := attacher.AttachFlow(closer); remove != nil {
			t.removers = append(t.removers, remove)
		}
	}
}

func (t *flowInterrupter) CountForward(n int) {
}

func (t *flowInterrupter) CountReverse(n int) {
}

func (t *flowInterrupter) FlowEstablished() {
}

func (t *flowInterrupter) CloseFlow(reason tun.FlowCloseReason) {
	t.closed = true
	for _, remove := range t.removers {
		remove()
	}
}
