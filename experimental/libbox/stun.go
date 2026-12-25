package libbox

import (
	"context"

	"github.com/sagernet/sing-box/common/leakcheck"
	"github.com/sagernet/sing-box/common/stun"
)

type STUNTest struct {
	ctx    context.Context
	cancel context.CancelFunc
}

func NewSTUNTest() *STUNTest {
	ctx, cancel := context.WithCancel(context.Background())
	return &STUNTest{ctx: ctx, cancel: cancel}
}

func (t *STUNTest) Start(server string, handler STUNTestHandler) {
	leakcheck.DoNonService(t.ctx, func(ctx context.Context) {
		go func() {
			result, err := stun.Run(stun.Options{
				Server:  server,
				Context: ctx,
				OnProgress: func(p stun.Progress) {
					leakcheck.WithoutNonService(ctx, func() {
						handler.OnProgress(STUNTestProgress{
							Phase:        int32(p.Phase),
							ExternalAddr: p.ExternalAddr,
							LatencyMs:    p.LatencyMs,
							NATMapping:   int32(p.NATMapping),
							NATFiltering: int32(p.NATFiltering),
						})
					})
				},
			})
			if err != nil {
				leakcheck.WithoutNonService(ctx, func() {
					handler.OnError(err.Error())
				})
				return
			}
			leakcheck.WithoutNonService(ctx, func() {
				handler.OnResult(STUNTestResult{
					ExternalAddr:     result.ExternalAddr,
					LatencyMs:        result.LatencyMs,
					NATMapping:       int32(result.NATMapping),
					NATFiltering:     int32(result.NATFiltering),
					NATTypeSupported: result.NATTypeSupported,
				})
			})
		}()
	})
}

func (t *STUNTest) Cancel() {
	t.cancel()
}
