package route

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/process"
)

type processCacheKey struct {
	Generation  uint64
	Network     string
	Source      netip.AddrPort
	Destination netip.AddrPort
	Level       process.FindLevel
}

type processCacheEntry struct {
	result *adapter.ConnectionOwner
	err    error
}

func (r *Router) findProcessInfoCached(ctx context.Context, network string, source netip.AddrPort, destination netip.AddrPort, level process.FindLevel) (*adapter.ConnectionOwner, error) {
	key := processCacheKey{
		Generation:  r.processCacheGeneration.Load(),
		Network:     network,
		Source:      source,
		Destination: destination,
		Level:       level,
	}
	if entry, ok := r.processCache.Get(key); ok {
		return entry.result, entry.err
	}
	result, err := process.FindProcessInfo(r.processSearcher, ctx, network, source, destination, level)
	if ctx.Err() == nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) && key.Generation == r.processCacheGeneration.Load() {
		r.processCache.Add(key, processCacheEntry{result: result, err: err})
	}
	return result, err
}

func (r *Router) searchProcessInfo(ctx context.Context, metadata *adapter.InboundContext) {
	if r.processSearcher == nil || metadata.ProcessInfo != nil {
		return
	}
	level := r.findProcessLevel()
	if level == process.FindLevelNone || !r.isLocalSource(metadata.Source.Addr) {
		return
	}
	var originDestination netip.AddrPort
	if metadata.OriginDestination.IsValid() {
		originDestination = metadata.OriginDestination.AddrPort()
	} else if metadata.Destination.IsIP() {
		originDestination = metadata.Destination.AddrPort()
	}
	initialLevel := level
	if r.lazyAndroidProcessPath {
		initialLevel = process.FindLevelOwner
	}
	processInfo, err := r.findProcessInfoCached(ctx, metadata.Network, metadata.Source.AddrPort(), originDestination, initialLevel)
	if err != nil {
		r.logger.InfoContext(ctx, "failed to search process: ", err)
		return
	}
	metadata.ProcessInfo = processInfo
	if r.lazyAndroidProcessPath {
		// Capture the socket tuple before DNS/routing rewrites the destination.
		// Metadata copies share one lookup and an immutable result.
		network, source := metadata.Network, metadata.Source.AddrPort()
		metadata.ProcessInfoResolver = sync.OnceValue(func() *adapter.ConnectionOwner {
			fullInfo, lookupErr := r.findProcessInfoCached(ctx, network, source, originDestination, process.FindLevelPath)
			if lookupErr != nil {
				r.logger.DebugContext(ctx, "find process path: ", lookupErr)
				return processInfo
			}
			return fullInfo
		})
	}
	if len(processInfo.ProcessPaths) > 0 {
		processPath := strings.Join(processInfo.ProcessPaths, ", ")
		if processInfo.UserName != "" {
			r.logger.InfoContext(ctx, "found process path: ", processPath, ", user: ", processInfo.UserName)
		} else if processInfo.UserId != -1 {
			r.logger.InfoContext(ctx, "found process path: ", processPath, ", user id: ", processInfo.UserId)
		} else {
			r.logger.InfoContext(ctx, "found process path: ", processPath)
		}
		return
	}
	if len(processInfo.PackageNames) > 0 {
		r.logger.InfoContext(ctx, "found package name: ", strings.Join(processInfo.PackageNames, ", "))
		return
	}
	if processInfo.UserId != -1 {
		if processInfo.UserName != "" {
			r.logger.InfoContext(ctx, "found user: ", processInfo.UserName)
		} else {
			r.logger.InfoContext(ctx, "found user id: ", processInfo.UserId)
		}
	}
}

func (r *Router) isLocalSource(source netip.Addr) bool {
	if source.IsLoopback() {
		return true
	}
	if r.platformInterface != nil {
		if slices.Contains(r.platformInterface.MyInterfaceAddress(), source) {
			return true
		}
	}
	for _, netInterface := range r.network.InterfaceFinder().Interfaces() {
		for _, prefix := range netInterface.Addresses {
			if prefix.Addr() == source {
				return true
			}
		}
	}
	return false
}
