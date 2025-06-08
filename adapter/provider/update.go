package provider

import (
	"cmp"
	"context"
	"maps"
	"os"
	"path/filepath"
	"reflect"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service/filemanager"
)

// ErrRestartRequired reports that a dynamic provider update cannot be hot-applied
// in place (for example, changing a stateful Tailscale/NetBird endpoint that keeps
// the same state_directory) and requires a restart to take effect.
var ErrRestartRequired = E.New("restart is required")

type updateNode struct {
	tag      string
	kind     string
	options  any
	outbound *option.Outbound
	endpoint *option.Endpoint
}

// UpdateNodes orders outbounds and endpoints together, so a subscription can
// introduce a detour and its users in either order without restarting them.
func (a *Adapter) UpdateNodes(outOpts []option.Outbound, epOpts []option.Endpoint) error {
	outTags, epTags := a.resolveOutboundTags(outOpts), a.resolveEndpointTags(epOpts)
	nodes := make(map[string]updateNode, len(outOpts)+len(epOpts))
	tags := append(append([]string(nil), outTags...), epTags...)
	for i := range outOpts {
		opt := &outOpts[i]
		nodes[outTags[i]] = updateNode{outTags[i], opt.Type, opt.Options, opt, nil}
	}
	for i := range epOpts {
		opt := &epOpts[i]
		if _, found := nodes[epTags[i]]; found {
			return E.New("duplicate provider node tag: ", epTags[i])
		}
		nodes[epTags[i]] = updateNode{epTags[i], opt.Type, opt.Options, nil, opt}
	}
	var ordered []updateNode
	internalDeps := make(map[string][]string, len(nodes))
	shadowTLSHadConsumer := make(map[string]bool)
	visiting, visited := make(map[string]bool), make(map[string]bool)
	var visit func(string) error
	visit = func(tag string) error {
		if visited[tag] {
			return nil
		}
		if visiting[tag] {
			return E.New("circular provider dependency: ", tag)
		}
		visiting[tag] = true
		node := nodes[tag]
		dependencies := nodeDependencies(node.options)
		for _, depRef := range dependencies {
			dep := depRef.Tag
			if dep == "" {
				continue
			}
			depNode, internal := nodes[dep]
			if len(depRef.Parameters) > 0 && a.Type() != C.ProviderTypeInline {
				if internal {
					return E.New("parameterized outbound reference to dynamic provider node is not supported: ", dep)
				}
				if _, owned := a.appliedOutbounds[dep]; owned {
					return E.New("parameterized outbound reference to dynamic provider node is not supported: ", dep)
				}
				if _, owned := a.appliedEndpoints[dep]; owned {
					return E.New("parameterized outbound reference to dynamic provider node is not supported: ", dep)
				}
				if a.outbound != nil {
					if err := a.outbound.BindReference(depRef, nil); err != nil {
						return E.Cause(err, "provider dependency ", dep)
					}
				}
			}
			if internal {
				internalDeps[tag] = append(internalDeps[tag], dep)
				if depNode.kind == C.TypeShadowTLS {
					shadowTLSHadConsumer[dep] = true
				}
				if err := visit(dep); err != nil {
					return err
				}
			} else {
				if _, found := a.outbound.Outbound(dep); !found {
					return E.New("provider dependency not found: ", dep)
				}
				// An old subscription node scheduled for removal is not a usable dependency.
				if _, owned := a.appliedOutbounds[dep]; owned {
					return E.New("provider dependency removed: ", dep)
				}
				if _, owned := a.appliedEndpoints[dep]; owned {
					return E.New("provider dependency removed: ", dep)
				}
			}
		}
		visiting[tag] = false
		visited[tag] = true
		ordered = append(ordered, node)
		return nil
	}
	for _, tag := range tags {
		if err := visit(tag); err != nil {
			return err
		}
	}
	a.outboundsAccess.RLock()
	activeOut := maps.Clone(a.outboundsByTag)
	activeEP := maps.Clone(a.endpointsByTag)
	a.outboundsAccess.RUnlock()
	type activeStatefulEndpoint struct {
		tag  string
		name string
		dir  string
	}
	var activeStateful []activeStatefulEndpoint
	for tag := range activeEP {
		if applied, ok := a.appliedEndpoints[tag]; ok {
			epCtx := adapter.WithContext(a.ctx, &adapter.InboundContext{Outbound: tag})
			if name, dir, stateful := endpointStateDirectory(epCtx, applied); stateful {
				activeStateful = append(activeStateful, activeStatefulEndpoint{
					tag:  tag,
					name: name,
					dir:  dir,
				})
			}
		}
	}
	var (
		preCheckValidationErr error
		duplicateStateDirErr  error
		restartErr            error
		restartErrPlain       error
		candidateStateful     []activeStatefulEndpoint
	)
	for _, node := range ordered {
		ctx := adapter.WithContext(a.ctx, &adapter.InboundContext{Outbound: node.tag})
		ownedOut := activeOut[node.tag]
		ownedEP := activeEP[node.tag]
		if ownedOut == nil && ownedEP == nil {
			if existing, exists := a.outbound.Outbound(node.tag); exists {
				if _, isEndpoint := existing.(adapter.Endpoint); isEndpoint {
					preCheckValidationErr = E.Errors(preCheckValidationErr, E.New("provider node tag conflicts with existing endpoint: ", node.tag))
				} else {
					preCheckValidationErr = E.Errors(preCheckValidationErr, E.New("provider node tag conflicts with existing outbound: ", node.tag))
				}
				continue
			}
		}
		if node.endpoint == nil {
			continue
		}
		newName, newDir, newStateful := endpointStateDirectory(ctx, *node.endpoint)
		if newStateful {
			duplicate := false
			for _, seen := range candidateStateful {
				if seen.name == newName && sameEndpointStateDirectory(ctx, newDir, seen.dir) {
					duplicateStateDirErr = E.Errors(duplicateStateDirErr, E.New(node.tag, ": duplicate ", newName, " state_directory (", newDir, ") conflicts with ", seen.tag))
					duplicate = true
					break
				}
			}
			if duplicate {
				continue
			}
			candidateStateful = append(candidateStateful, activeStatefulEndpoint{
				tag:  node.tag,
				name: newName,
				dir:  newDir,
			})
		}
		if ownedEP != nil && reflect.DeepEqual(*node.endpoint, a.appliedEndpoints[node.tag]) {
			continue
		}
		if newStateful {
			blockedByRestart := false
			for _, active := range activeStateful {
				if active.name == newName && sameEndpointStateDirectory(ctx, newDir, active.dir) {
					restartErr = E.Errors(restartErr, E.Cause(ErrRestartRequired, node.tag, ": hot-replacing ", newName, " endpoint with the same state_directory (", newDir, ") is not supported"))
					restartErrPlain = E.Errors(restartErrPlain, E.Cause(E.New("hot-replacing ", newName, " endpoint with the same state_directory (", newDir, ") is not supported; restart is required"), node.tag))
					blockedByRestart = true
					break
				}
			}
			if blockedByRestart {
				continue
			}
		}
		if inlineCertEndpointType := dynamicInlineCertEndpointType(a.Type(), node.options); inlineCertEndpointType != "" {
			preCheckValidationErr = E.Errors(preCheckValidationErr, E.Cause(E.New("inline certificate_provider is not supported for dynamic provider ", inlineCertEndpointType, " endpoint; reference a shared certificate_provider tag instead"), node.tag))
		}
	}
	if duplicateStateDirErr != nil {
		return E.Errors(preCheckValidationErr, duplicateStateDirErr, restartErrPlain)
	}
	if restartErr != nil {
		if preCheckValidationErr != nil {
			return E.Errors(preCheckValidationErr, restartErrPlain)
		}
		return restartErr
	}
	outTagSet := make(map[string]bool, len(outTags))
	for _, tag := range outTags {
		outTagSet[tag] = true
	}
	prevAppliedOut := maps.Clone(a.appliedOutbounds)
	prevAppliedEP := maps.Clone(a.appliedEndpoints)
	prevShadowTLSHadConsumer := make(map[string]bool)
	for _, applied := range prevAppliedOut {
		for _, depRef := range nodeDependencies(applied.Options) {
			if prevDep, ok := prevAppliedOut[depRef.Tag]; ok && prevDep.Type == C.TypeShadowTLS {
				prevShadowTLSHadConsumer[depRef.Tag] = true
			}
		}
	}
	for _, applied := range prevAppliedEP {
		for _, depRef := range nodeDependencies(applied.Options) {
			if prevDep, ok := prevAppliedOut[depRef.Tag]; ok && prevDep.Type == C.TypeShadowTLS {
				prevShadowTLSHadConsumer[depRef.Tag] = true
			}
		}
	}
	outByTag, epByTag := make(map[string]adapter.Outbound), make(map[string]adapter.Outbound)
	createdOrReplaced := make(map[string]bool)
	failedTags := make(map[string]bool)
	failedShadowTLSChain := make(map[string]bool)
	updatedOK := make(map[string]bool)
	retainedOld := make(map[string]bool)
	var retainedOutTags, retainedEPTags []string
	retainedOutSet := make(map[string]bool)
	markFailedShadowTLSChain := func(node updateNode) {
		if node.kind == C.TypeShadowTLS {
			failedShadowTLSChain[node.tag] = true
			return
		}
		for _, dep := range internalDeps[node.tag] {
			if nodes[dep].kind == C.TypeShadowTLS || failedShadowTLSChain[dep] {
				failedShadowTLSChain[node.tag] = true
				return
			}
		}
		var prevOpts any
		if applied, ok := prevAppliedOut[node.tag]; ok {
			prevOpts = applied.Options
		} else if applied, ok := prevAppliedEP[node.tag]; ok {
			prevOpts = applied.Options
		}
		for _, depRef := range nodeDependencies(prevOpts) {
			if prevDep, ok := prevAppliedOut[depRef.Tag]; ok && prevDep.Type == C.TypeShadowTLS {
				failedShadowTLSChain[node.tag] = true
				return
			}
		}
	}
	var retainOldShadowTLSDeps func(options any, visited map[string]bool)
	retainOldShadowTLSDeps = func(options any, visited map[string]bool) {
		for _, depRef := range nodeDependencies(options) {
			dep := depRef.Tag
			if dep == "" || visited[dep] {
				continue
			}
			oldDep := activeOut[dep]
			if oldDep == nil || oldDep.Type() != C.TypeShadowTLS {
				continue
			}
			visited[dep] = true
			if prevShadowTLSHadConsumer[dep] {
				shadowTLSHadConsumer[dep] = true
			}
			if outByTag[dep] == nil {
				outByTag[dep] = oldDep
				if !outTagSet[dep] && !retainedOutSet[dep] {
					retainedOutTags = append(retainedOutTags, dep)
					retainedOutSet[dep] = true
				}
			}
			if applied, ok := prevAppliedOut[dep]; ok {
				retainOldShadowTLSDeps(applied.Options, visited)
			}
		}
	}
	retainOwned := func(tag string, ownedOut adapter.Outbound, ownedEP adapter.Outbound, isOutbound bool) {
		visited := make(map[string]bool)
		if isOutbound {
			if ownedOut != nil {
				outByTag[tag] = ownedOut
				retainedOld[tag] = true
				if applied, ok := prevAppliedOut[tag]; ok {
					retainOldShadowTLSDeps(applied.Options, visited)
				}
			} else if ownedEP != nil {
				epByTag[tag] = ownedEP
				retainedEPTags = append(retainedEPTags, tag)
				retainedOld[tag] = true
				if applied, ok := prevAppliedEP[tag]; ok {
					retainOldShadowTLSDeps(applied.Options, visited)
				}
			}
			return
		}
		if ownedEP != nil {
			epByTag[tag] = ownedEP
			retainedOld[tag] = true
			if applied, ok := prevAppliedEP[tag]; ok {
				retainOldShadowTLSDeps(applied.Options, visited)
			}
		} else if ownedOut != nil {
			outByTag[tag] = ownedOut
			retainedOld[tag] = true
			if !retainedOutSet[tag] {
				retainedOutTags = append(retainedOutTags, tag)
				retainedOutSet[tag] = true
			}
			if applied, ok := prevAppliedOut[tag]; ok {
				retainOldShadowTLSDeps(applied.Options, visited)
			}
		}
	}
	var updateErr error
	for _, node := range ordered {
		ctx := adapter.WithContext(a.ctx, &adapter.InboundContext{Outbound: node.tag})
		ownedOut := activeOut[node.tag]
		ownedEP := activeEP[node.tag]
		if ownedOut == nil && ownedEP == nil {
			if existing, exists := a.outbound.Outbound(node.tag); exists {
				failedTags[node.tag] = true
				markFailedShadowTLSChain(node)
				if _, isEndpoint := existing.(adapter.Endpoint); isEndpoint {
					updateErr = E.Errors(updateErr, E.New("provider node tag conflicts with existing endpoint: ", node.tag))
				} else {
					updateErr = E.Errors(updateErr, E.New("provider node tag conflicts with existing outbound: ", node.tag))
				}
				continue
			}
		}
		var missingShadowTLSDep string
		for _, dep := range internalDeps[node.tag] {
			if (nodes[dep].kind == C.TypeShadowTLS && (outByTag[dep] == nil || failedTags[dep])) || failedShadowTLSChain[dep] {
				missingShadowTLSDep = dep
				break
			}
		}
		if missingShadowTLSDep != "" {
			failedTags[node.tag] = true
			failedShadowTLSChain[node.tag] = true
			updateErr = E.Errors(updateErr, E.Cause(E.New("provider shadowtls dependency unavailable: ", missingShadowTLSDep), node.tag))
			retainOwned(node.tag, ownedOut, ownedEP, node.outbound != nil)
			continue
		}
		if node.outbound != nil {
			if ownedOut != nil && reflect.DeepEqual(*node.outbound, prevAppliedOut[node.tag]) {
				outByTag[node.tag] = ownedOut
				updatedOK[node.tag] = true
				continue
			}
			err := a.outbound.Replace(ctx, a.router, a.logFactory.NewLogger("outbound/"+node.kind+"["+node.tag+"]"), node.tag, node.kind, node.options)
			if err != nil {
				failedTags[node.tag] = true
				markFailedShadowTLSChain(node)
				updateErr = E.Errors(updateErr, E.Cause(err, node.tag))
				retainOwned(node.tag, ownedOut, ownedEP, true)
				continue
			}
			current, _ := a.outbound.Outbound(node.tag)
			a.appliedOutbounds[node.tag] = *node.outbound
			outByTag[node.tag] = current
			createdOrReplaced[node.tag] = true
			updatedOK[node.tag] = true
		} else {
			if ownedEP != nil && reflect.DeepEqual(*node.endpoint, prevAppliedEP[node.tag]) {
				epByTag[node.tag] = ownedEP
				updatedOK[node.tag] = true
				continue
			}
			if inlineCertEndpointType := dynamicInlineCertEndpointType(a.Type(), node.options); inlineCertEndpointType != "" {
				failedTags[node.tag] = true
				markFailedShadowTLSChain(node)
				updateErr = E.Errors(updateErr, E.Cause(E.New("inline certificate_provider is not supported for dynamic provider ", inlineCertEndpointType, " endpoint; reference a shared certificate_provider tag instead"), node.tag))
				retainOwned(node.tag, ownedOut, ownedEP, false)
				continue
			}
			err := a.outbound.ReplaceEndpoint(ctx, a.router, a.logFactory.NewLogger("endpoint/"+node.kind+"["+node.tag+"]"), node.tag, node.kind, node.options)
			if err != nil {
				failedTags[node.tag] = true
				markFailedShadowTLSChain(node)
				updateErr = E.Errors(updateErr, E.Cause(err, node.tag))
				retainOwned(node.tag, ownedOut, ownedEP, false)
				continue
			}
			current, _ := a.outbound.Outbound(node.tag)
			a.appliedEndpoints[node.tag] = *node.endpoint
			epByTag[node.tag] = current
			createdOrReplaced[node.tag] = true
			updatedOK[node.tag] = true
		}
	}
	if len(retainedOld) > 0 {
		usedByUpdatedOK := make(map[string]bool)
		var okQueue []string
		enqueueOK := func(options any) {
			for _, depRef := range nodeDependencies(options) {
				if depRef.Tag != "" {
					okQueue = append(okQueue, depRef.Tag)
				}
			}
		}
		for tag := range updatedOK {
			if ob := outByTag[tag]; ob != nil {
				if ob.Type() == C.TypeShadowTLS && shadowTLSHadConsumer[tag] {
					continue
				}
				if applied, ok := a.appliedOutbounds[tag]; ok {
					enqueueOK(applied.Options)
				}
			} else if epByTag[tag] != nil {
				if applied, ok := a.appliedEndpoints[tag]; ok {
					enqueueOK(applied.Options)
				}
			}
		}
		for head := 0; head < len(okQueue); head++ {
			depTag := okQueue[head]
			if usedByUpdatedOK[depTag] {
				continue
			}
			ob := outByTag[depTag]
			if ob == nil || ob.Type() != C.TypeShadowTLS {
				continue
			}
			usedByUpdatedOK[depTag] = true
			if applied, ok := a.appliedOutbounds[depTag]; ok {
				enqueueOK(applied.Options)
			}
		}

		neededByRetainedOld := make(map[string]bool)
		var oldQueue []string
		enqueueOld := func(options any) {
			for _, depRef := range nodeDependencies(options) {
				if depRef.Tag != "" {
					oldQueue = append(oldQueue, depRef.Tag)
				}
			}
		}
		for tag := range retainedOld {
			if applied, ok := prevAppliedOut[tag]; ok {
				enqueueOld(applied.Options)
			} else if applied, ok := prevAppliedEP[tag]; ok {
				enqueueOld(applied.Options)
			}
		}
		for head := 0; head < len(oldQueue); head++ {
			depTag := oldQueue[head]
			if neededByRetainedOld[depTag] {
				continue
			}
			prevDep, ok := prevAppliedOut[depTag]
			if !ok || prevDep.Type != C.TypeShadowTLS {
				continue
			}
			neededByRetainedOld[depTag] = true
			enqueueOld(prevDep.Options)
		}

		rollbackBlocked := make(map[string]bool)
		canRollbackShadowTLS := func(targetTag string, prevOpt option.Outbound) (bool, string) {
			deps := nodeDependencies(prevOpt.Options)
			for _, depRef := range deps {
				dep := depRef.Tag
				if dep == "" {
					continue
				}
				if rollbackBlocked[dep] {
					return false, "dependency rollback aborted: " + dep
				}
				if outByTag[dep] != nil || epByTag[dep] != nil {
					continue
				}
				if activeOut[dep] != nil || activeEP[dep] != nil {
					return false, "dependency removed: " + dep
				}
				if _, exists := a.outbound.Outbound(dep); !exists {
					return false, "dependency not found: " + dep
				}
			}
			visited := make(map[string]bool)
			var stack []string
			for _, depRef := range deps {
				if depRef.Tag != "" {
					stack = append(stack, depRef.Tag)
				}
			}
			for len(stack) > 0 {
				cur := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				if cur == targetTag {
					return false, "circular dependency"
				}
				if visited[cur] {
					continue
				}
				visited[cur] = true
				var curOpts any
				if outByTag[cur] != nil {
					if applied, ok := a.appliedOutbounds[cur]; ok {
						curOpts = applied.Options
					}
				} else if epByTag[cur] != nil {
					if applied, ok := a.appliedEndpoints[cur]; ok {
						curOpts = applied.Options
					}
				}
				for _, nextRef := range nodeDependencies(curOpts) {
					if nextRef.Tag != "" {
						stack = append(stack, nextRef.Tag)
					}
				}
			}
			return true, ""
		}
		evictRetainedDependingOn := func(blockedTag string) {
			evicted := map[string]bool{blockedTag: true}
			for {
				changed := false
				for tag := range retainedOld {
					if evicted[tag] {
						continue
					}
					var opts any
					if applied, ok := prevAppliedOut[tag]; ok {
						opts = applied.Options
					} else if applied, ok := prevAppliedEP[tag]; ok {
						opts = applied.Options
					}
					for _, depRef := range nodeDependencies(opts) {
						if evicted[depRef.Tag] {
							evicted[tag] = true
							delete(outByTag, tag)
							delete(epByTag, tag)
							delete(retainedOld, tag)
							changed = true
							break
						}
					}
				}
				for tag, prevOpt := range prevAppliedOut {
					if evicted[tag] || prevOpt.Type != C.TypeShadowTLS {
						continue
					}
					for _, depRef := range nodeDependencies(prevOpt.Options) {
						if evicted[depRef.Tag] {
							evicted[tag] = true
							changed = true
							break
						}
					}
				}
				if !changed {
					break
				}
			}
		}

		for _, node := range ordered {
			if node.kind != C.TypeShadowTLS || usedByUpdatedOK[node.tag] {
				continue
			}
			needsCheck := (createdOrReplaced[node.tag] && neededByRetainedOld[node.tag]) || retainedOld[node.tag]
			if !needsCheck {
				continue
			}
			prevOpt, hadPrev := prevAppliedOut[node.tag]
			if !hadPrev {
				continue
			}
			if ok, reason := canRollbackShadowTLS(node.tag, prevOpt); !ok {
				rollbackBlocked[node.tag] = true
				if createdOrReplaced[node.tag] {
					updateErr = E.Errors(updateErr, E.New("cannot rollback shadowtls outbound ", node.tag, ": ", reason))
				} else {
					updateErr = E.Errors(updateErr, E.New("cannot retain shadowtls outbound ", node.tag, ": ", reason))
					delete(outByTag, node.tag)
					delete(retainedOld, node.tag)
				}
				evictRetainedDependingOn(node.tag)
				continue
			}
			if !createdOrReplaced[node.tag] {
				continue
			}
			depCtx := adapter.WithContext(a.ctx, &adapter.InboundContext{Outbound: node.tag})
			rollbackErr := a.outbound.Replace(depCtx, a.router, a.logFactory.NewLogger("outbound/"+prevOpt.Type+"["+node.tag+"]"), node.tag, prevOpt.Type, prevOpt.Options)
			if rollbackErr != nil {
				rollbackBlocked[node.tag] = true
				updateErr = E.Errors(updateErr, E.Cause(rollbackErr, "rollback shadowtls outbound ", node.tag))
				evictRetainedDependingOn(node.tag)
				continue
			}
			current, _ := a.outbound.Outbound(node.tag)
			a.appliedOutbounds[node.tag] = prevOpt
			outByTag[node.tag] = current
			createdOrReplaced[node.tag] = false
		}
	}
	if len(shadowTLSHadConsumer) > 0 {
		reachableShadowTLS := make(map[string]bool)
		var queue []string
		enqueueOptions := func(options any) {
			for _, depRef := range nodeDependencies(options) {
				if depRef.Tag != "" {
					queue = append(queue, depRef.Tag)
				}
			}
		}
		for tag, ob := range outByTag {
			if ob.Type() == C.TypeShadowTLS && shadowTLSHadConsumer[tag] {
				if activeOut[tag] != nil && !prevShadowTLSHadConsumer[tag] {
					reachableShadowTLS[tag] = true
				} else {
					continue
				}
			}
			if applied, ok := a.appliedOutbounds[tag]; ok {
				enqueueOptions(applied.Options)
			}
		}
		for tag := range epByTag {
			if applied, ok := a.appliedEndpoints[tag]; ok {
				enqueueOptions(applied.Options)
			}
		}
		for head := 0; head < len(queue); head++ {
			depTag := queue[head]
			if reachableShadowTLS[depTag] {
				continue
			}
			ob := outByTag[depTag]
			if ob == nil || ob.Type() != C.TypeShadowTLS {
				continue
			}
			reachableShadowTLS[depTag] = true
			if applied, ok := a.appliedOutbounds[depTag]; ok {
				enqueueOptions(applied.Options)
			}
		}
		for tag := range shadowTLSHadConsumer {
			ob := outByTag[tag]
			if ob == nil || ob.Type() != C.TypeShadowTLS || reachableShadowTLS[tag] {
				continue
			}
			delete(outByTag, tag)
			if createdOrReplaced[tag] {
				if err := a.outbound.Remove(tag); err != nil {
					a.logger.Error(err, "close orphaned shadowtls outbound [", tag, "]")
				}
				delete(a.appliedOutbounds, tag)
			}
		}
	}
	keepTags := make(map[string]bool, len(outByTag)+len(epByTag))
	for tag := range outByTag {
		keepTags[tag] = true
	}
	for tag := range epByTag {
		keepTags[tag] = true
	}
	a.removeUseless(keepTags)
	var outbounds, endpoints []adapter.Outbound
	for _, tag := range outTags {
		if node := outByTag[tag]; node != nil {
			outbounds = append(outbounds, node)
		}
	}
	for _, tag := range retainedOutTags {
		if node := outByTag[tag]; node != nil {
			outbounds = append(outbounds, node)
		}
	}
	for _, tag := range epTags {
		if node := epByTag[tag]; node != nil {
			endpoints = append(endpoints, node)
		}
	}
	for _, tag := range retainedEPTags {
		if node := epByTag[tag]; node != nil {
			endpoints = append(endpoints, node)
		}
	}
	a.outboundsAccess.Lock()
	a.outbounds, a.outboundsByTag = outbounds, outByTag
	a.endpoints, a.endpointsByTag = endpoints, epByTag
	a.outboundsAccess.Unlock()
	for tag := range a.appliedOutbounds {
		if _, found := outByTag[tag]; !found {
			delete(a.appliedOutbounds, tag)
		}
	}
	for tag := range a.appliedEndpoints {
		if _, found := epByTag[tag]; !found {
			delete(a.appliedEndpoints, tag)
		}
	}
	if a.enabled && a.history != nil {
		a.run(func() { a.HealthCheck(a.ctx) })
	}
	return updateErr
}

func nodeDependencies(options any) []option.OutboundReference {
	var dependencies []option.OutboundReference
	if opts, ok := options.(option.DialerOptionsWrapper); ok {
		if detour := opts.TakeDialerOptions().Detour; detour.Tag != "" {
			dependencies = append(dependencies, detour)
		}
	}
	switch opts := options.(type) {
	case *option.SelectorOutboundOptions:
		dependencies = append(dependencies, opts.Outbounds...)
		if opts.Default.Tag != "" {
			dependencies = append(dependencies, opts.Default)
		}
	case *option.LoadBalanceOutboundOptions:
		dependencies = append(dependencies, opts.Outbounds...)
	case *option.URLTestOutboundOptions:
		dependencies = append(dependencies, opts.Outbounds...)
	case *option.TailscaleEndpointOptions:
		if opts != nil {
			for _, nested := range []*option.DialerOptions{opts.DERPDialer, opts.WireGuardDialer} {
				if nested != nil && nested.Detour.Tag != "" {
					dependencies = append(dependencies, nested.Detour)
				}
			}
		}
	case *option.NetBirdEndpointOptions:
		if opts != nil {
			for _, nested := range []*option.DialerOptions{opts.RelayDialer, opts.WireGuardDialer} {
				if nested != nil && nested.Detour.Tag != "" {
					dependencies = append(dependencies, nested.Detour)
				}
			}
		}
	}
	return dependencies
}

func endpointStateDirectory(ctx context.Context, ep option.Endpoint) (name string, directory string, ok bool) {
	var rawDir string
	switch opts := ep.Options.(type) {
	case *option.TailscaleEndpointOptions:
		if opts == nil {
			return "", "", false
		}
		name = "Tailscale"
		rawDir = cmp.Or(opts.StateDirectory, "tailscale")
	case *option.NetBirdEndpointOptions:
		if opts == nil {
			return "", "", false
		}
		name = "NetBird"
		rawDir = cmp.Or(opts.StateDirectory, "netbird")
	default:
		return "", "", false
	}
	directory = filemanager.BasePath(ctx, os.ExpandEnv(rawDir))
	directory, _ = filepath.Abs(directory)
	return name, directory, true
}

func sameEndpointStateDirectory(ctx context.Context, first, second string) bool {
	if first == second {
		return true
	}
	firstInfo, err := filemanager.Stat(ctx, first)
	if err != nil {
		return false
	}
	secondInfo, err := filemanager.Stat(ctx, second)
	return err == nil && os.SameFile(firstInfo, secondInfo)
}

func dynamicInlineCertEndpointType(providerType string, options any) string {
	if providerType == C.ProviderTypeInline {
		return ""
	}
	switch serverOptions := options.(type) {
	case *option.IKEv2ServerEndpointOptions:
		if serverOptions != nil && serverOptions.CertificateProvider != nil && !serverOptions.CertificateProvider.IsShared() {
			return C.TypeIKEv2Server
		}
	case *option.SSTPServerEndpointOptions:
		if serverOptions != nil && serverOptions.TLS != nil && serverOptions.TLS.CertificateProvider != nil && !serverOptions.TLS.CertificateProvider.IsShared() {
			return C.TypeSSTPServer
		}
	}
	return ""
}
