package adapter

import (
	"context"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/sagernet/sing-box/common/taskmonitor"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
)

// BoxCloser closes the complete instance, including all scoped components.
type BoxCloser interface {
	Close() error
}

type SimpleLifecycle interface {
	Start() error
	Close() error
}

type StartStage uint8

const (
	StartStateInitialize StartStage = iota
	StartStateStart
	StartStatePostStart
	StartStateStarted
)

var ListStartStages = []StartStage{
	StartStateInitialize,
	StartStateStart,
	StartStatePostStart,
	StartStateStarted,
}

func (s StartStage) String() string {
	switch s {
	case StartStateInitialize:
		return "initialize"
	case StartStateStart:
		return "start"
	case StartStatePostStart:
		return "post-start"
	case StartStateStarted:
		return "finish-start"
	default:
		panic("unknown stage")
	}
}

type Lifecycle interface {
	Start(stage StartStage, scope *Scope) error
}

type LifecycleService interface {
	Name() string
	Lifecycle
}

type Scope struct {
	ctx          context.Context
	cancel       context.CancelFunc
	logger       log.ContextLogger
	access       sync.Mutex
	closed       bool
	activeStarts int
	cleanups     []func() error
	children     map[Lifecycle]*Scope
}

func NewScope(ctx context.Context, logger log.ContextLogger) *Scope {
	ctx, cancel := context.WithCancel(ctx)
	return &Scope{
		ctx:      ctx,
		cancel:   cancel,
		logger:   logger,
		children: make(map[Lifecycle]*Scope),
	}
}

func (s *Scope) Context() context.Context {
	return s.ctx
}

func (s *Scope) Add(cleanup func() error) {
	s.access.Lock()
	if s.closed && s.activeStarts == 0 {
		s.access.Unlock()
		err := runCleanups([]func() error{cleanup})
		if err != nil && s.logger != nil {
			s.logger.Error(err)
		}
		return
	}
	s.cleanups = append(s.cleanups, cleanup)
	s.access.Unlock()
}

func (s *Scope) Start(name string, component Lifecycle, stage StartStage) error {
	s.access.Lock()
	if s.closed {
		err := s.ctx.Err()
		s.access.Unlock()
		if err != nil {
			return err
		}
		return os.ErrClosed
	}
	err := s.ctx.Err()
	if err != nil {
		s.access.Unlock()
		return err
	}
	child, loaded := s.children[component]
	if !loaded {
		child = NewScope(s.ctx, s.logger)
		s.children[component] = child
		s.cleanups = append(s.cleanups, func() error {
			done := LogElapsed(s.logger, "close ", name)
			monitor := taskmonitor.New(s.logger, C.StopTimeout)
			monitor.Start("close ", name)
			closeErr := child.Close()
			monitor.Finish()
			done()
			if closeErr != nil {
				return E.Cause(closeErr, "close ", name)
			}
			return nil
		})
	}
	s.access.Unlock()

	child.access.Lock()
	if child.closed {
		childErr := child.ctx.Err()
		child.access.Unlock()
		if childErr == nil {
			childErr = os.ErrClosed
		}
		return E.Cause(childErr, stage, " ", name)
	}
	child.activeStarts++
	child.access.Unlock()

	done := LogElapsed(s.logger, stage, " ", name)
	monitor := taskmonitor.New(s.logger, C.StartTimeout)
	monitor.Start(stage, " ", name)
	err = component.Start(stage, child)
	monitor.Finish()
	done()

	child.access.Lock()
	child.activeStarts--
	var lateCleanups []func() error
	if child.closed && child.activeStarts == 0 {
		lateCleanups = child.cleanups
		child.cleanups = nil
		child.children = nil
	}
	childClosed := child.closed
	childCtxErr := child.ctx.Err()
	child.access.Unlock()

	if len(lateCleanups) > 0 {
		lateCloseErr := runCleanups(lateCleanups)
		if lateCloseErr != nil && s.logger != nil {
			s.logger.Error(E.Cause(lateCloseErr, "close ", name))
		}
	}
	if err != nil {
		return E.Cause(err, stage, " ", name)
	}
	if childClosed {
		if childCtxErr == nil {
			childCtxErr = os.ErrClosed
		}
		return E.Cause(childCtxErr, stage, " ", name)
	}
	return nil
}

func (s *Scope) Close() error {
	s.access.Lock()
	if s.closed {
		s.access.Unlock()
		return nil
	}
	s.closed = true
	s.cancel()
	cleanups := s.cleanups
	s.cleanups = nil
	s.children = nil
	s.access.Unlock()
	return runCleanups(cleanups)
}

func runCleanups(cleanups []func() error) error {
	var cleanupErrors []error
	for _, cleanup := range slices.Backward(cleanups) {
		cleanupErrors = append(cleanupErrors, E.Expand(cleanup())...)
	}
	return E.Errors(common.Filter(cleanupErrors, func(it error) bool {
		return !E.IsClosed(it) && !E.IsCanceled(it)
	})...)
}

func LogElapsed(logger log.ContextLogger, description ...any) func() {
	prefix := F.ToString(description...)
	startTime := time.Now()
	timer := time.AfterFunc(time.Second, func() {
		logger.Trace(prefix, "...")
	})
	return func() {
		if timer.Stop() {
			return
		}
		logger.Trace(prefix, " completed (", F.Seconds(time.Since(startTime).Seconds()), "s)")
	}
}
