//go:build linux

package process

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/unix"
)

const (
	pathProc = "/proc"

	processCandidatesPerUID = 32
	processScanAllUsers     = ^uint32(0)
)

var _ Searcher = (*linuxSearcher)(nil)

type linuxSearcher struct {
	logger              log.ContextLogger
	packageManager      tun.PackageManager
	diagConns           [4]*socketDiagConn
	euid                uint32
	crossUserAccess     bool
	isAndroid           bool
	candidateAccess     sync.Mutex
	candidateGeneration uint64
	candidates          map[uint32][]int
	processPathCache    *processPathCache
}

func NewSearcher(config Config) (Searcher, error) {
	searcher := &linuxSearcher{
		logger:          config.Logger,
		packageManager:  config.PackageManager,
		euid:            uint32(os.Geteuid()),
		crossUserAccess: hasCrossUserProcessAccess(),
		isAndroid:       C.IsAndroid,
		candidates:      make(map[uint32][]int),
	}
	searcher.processPathCache = newProcessPathCache(searcher.buildProcessPaths)
	for _, family := range []uint8{syscall.AF_INET, syscall.AF_INET6} {
		for _, protocol := range []uint8{syscall.IPPROTO_TCP, syscall.IPPROTO_UDP} {
			searcher.diagConns[socketDiagConnIndex(family, protocol)] = &socketDiagConn{
				family:   family,
				protocol: protocol,
				fd:       -1,
			}
		}
	}
	return searcher, nil
}

func hasCrossUserProcessAccess() bool {
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if unix.Capget(&header, &data[0]) != nil {
		return false
	}
	return data[0].Effective&(1<<unix.CAP_SYS_PTRACE) != 0
}

func (s *linuxSearcher) ResetCache() {
	s.candidateAccess.Lock()
	s.candidateGeneration++
	clear(s.candidates)
	s.candidateAccess.Unlock()
	s.processPathCache.reset()
}

func (s *linuxSearcher) Close() error {
	s.processPathCache.close()
	var errs []error
	for _, conn := range s.diagConns {
		if conn == nil {
			continue
		}
		errs = append(errs, conn.Close())
	}
	return E.Errors(errs...)
}

func (s *linuxSearcher) FindProcessInfo(ctx context.Context, network string, source netip.AddrPort, destination netip.AddrPort, level FindLevel) (*adapter.ConnectionOwner, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	inode, uid, err := s.resolveSocketByNetlink(network, source, destination)
	if err != nil {
		return nil, err
	}
	processInfo := &adapter.ConnectionOwner{
		UserId: int32(uid),
	}
	completeProcessInfo(processInfo, s.packageManager)
	if level == FindLevelNone {
		return processInfo, nil
	}
	if level == FindLevelOwner && (!s.isAndroid || len(processInfo.PackageNames) > 0) {
		processInfo.ProcessPaths = filterProcessPaths(s.processPathCache.cached(inode, uid))
		return processInfo, nil
	}
	processPaths, err := s.findProcessPaths(ctx, inode, uid, level >= FindLevelPath)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}
		s.logger.DebugContext(ctx, "find process path: ", err)
	} else {
		processInfo.ProcessPaths = filterProcessPaths(processPaths)
	}
	return processInfo, nil
}

// Android applications are forked from zygote, so their executable is
// app_process and identifies no application.
func filterProcessPaths(processPaths []string) []string {
	if !C.IsAndroid {
		return processPaths
	}
	return common.Filter(processPaths, func(processPath string) bool {
		return !strings.HasPrefix(processPath, "/system/bin/app_process")
	})
}

// FindProcessInfoByPID resolves process metadata without scanning socket file
// descriptors across procfs. The caller already established socket ownership.
func FindProcessInfoByPID(processID uint32, userID uint32, packageManager tun.PackageManager) (*adapter.ConnectionOwner, error) {
	processInfo := &adapter.ConnectionOwner{
		ProcessID: processID,
		UserId:    int32(userID),
	}
	processPath, err := os.Readlink(filepath.Join(pathProc, strconv.FormatUint(uint64(processID), 10), "exe"))
	if err == nil {
		processInfo.ProcessPaths = filterProcessPaths([]string{strings.TrimSuffix(processPath, " (deleted)")})
	}
	completeProcessInfo(processInfo, packageManager)
	return processInfo, err
}

func (s *linuxSearcher) resolveSocketByNetlink(network string, source netip.AddrPort, destination netip.AddrPort) (inode, uid uint32, err error) {
	source = netip.AddrPortFrom(source.Addr().Unmap(), source.Port())
	destination = netip.AddrPortFrom(destination.Addr().Unmap(), destination.Port())
	family, protocol, err := socketDiagSettings(network, source)
	if err != nil {
		return 0, 0, err
	}
	conn := s.diagConns[socketDiagConnIndex(family, protocol)]
	if conn == nil {
		return 0, 0, E.New("missing socket diag connection for family=", family, " protocol=", protocol)
	}
	if destination.IsValid() && source.Addr().BitLen() == destination.Addr().BitLen() {
		inode, uid, err = conn.query(source, destination)
		if err == nil {
			return inode, uid, nil
		}
		if !errors.Is(err, ErrNotFound) {
			return 0, 0, err
		}
	}
	return dumpSocketDiag(family, protocol, source, destination)
}

func (s *linuxSearcher) findProcessPaths(ctx context.Context, inode, uid uint32, required bool) ([]string, error) {
	if !s.crossUserAccess && uid != s.euid {
		return nil, E.New("missing CAP_SYS_PTRACE to inspect processes of uid ", uid)
	}
	if processPaths := s.processPathCache.cached(inode, uid); len(processPaths) > 0 {
		return processPaths, nil
	}
	if required {
		if processPaths := s.searchCandidates(ctx, inode, uid); len(processPaths) > 0 {
			return processPaths, nil
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	return s.processPathCache.find(ctx, inode, uid, required)
}

func (s *linuxSearcher) searchCandidates(ctx context.Context, inode, uid uint32) []string {
	s.candidateAccess.Lock()
	generation := s.candidateGeneration
	pids := slices.Clone(s.candidates[uid])
	s.candidateAccess.Unlock()
	if len(pids) == 0 {
		return nil
	}
	var (
		processPaths []string
		matched      []int
		stale        []int
		buffer       = make([]byte, syscall.PathMax)
	)
	for _, pid := range pids {
		if ctx.Err() != nil {
			return nil
		}
		inodes, err := readProcessSocketInodes(ctx, pid, buffer)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return nil
			}
			stale = append(stale, pid)
			continue
		}
		if !slices.Contains(inodes, inode) {
			continue
		}
		exePath, err := readProcessExe(pid)
		if err != nil {
			stale = append(stale, pid)
			continue
		}
		matched = append(matched, pid)
		if !slices.Contains(processPaths, exePath) {
			processPaths = append(processPaths, exePath)
		}
	}
	if len(matched) > 0 || len(stale) > 0 {
		s.updateCandidates(generation, uid, matched, stale)
	}
	return processPaths
}

func (s *linuxSearcher) updateCandidates(generation uint64, uid uint32, promoted []int, removed []int) {
	s.candidateAccess.Lock()
	defer s.candidateAccess.Unlock()
	if s.candidateGeneration != generation {
		return
	}
	candidates := slices.Clone(promoted)
	for _, pid := range s.candidates[uid] {
		if len(candidates) >= processCandidatesPerUID {
			break
		}
		if !slices.Contains(promoted, pid) && !slices.Contains(removed, pid) {
			candidates = append(candidates, pid)
		}
	}
	if len(candidates) > processCandidatesPerUID {
		candidates = candidates[:processCandidatesPerUID]
	}
	if len(candidates) == 0 {
		delete(s.candidates, uid)
	} else {
		s.candidates[uid] = candidates
	}
}

func (s *linuxSearcher) buildProcessPaths(ctx context.Context, scanUID uint32) (map[uint32][]string, error) {
	s.candidateAccess.Lock()
	generation := s.candidateGeneration
	s.candidateAccess.Unlock()
	names, err := readDirNames(pathProc)
	if err != nil {
		return nil, err
	}
	buffer := make([]byte, syscall.PathMax)
	processPaths := make(map[uint32][]string)
	candidatesByUID := make(map[uint32][]int)
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		pid, err := strconv.Atoi(name)
		if err != nil {
			continue
		}
		var stat syscall.Stat_t
		if syscall.Stat(filepath.Join(pathProc, name), &stat) != nil {
			continue
		}
		if scanUID != processScanAllUsers && stat.Uid != scanUID {
			continue
		}
		if !s.crossUserAccess && stat.Uid != s.euid {
			continue
		}
		inodes, err := readProcessSocketInodes(ctx, pid, buffer)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return nil, err
			}
			continue
		}
		if len(inodes) == 0 {
			continue
		}
		exePath, err := readProcessExe(pid)
		if err != nil {
			continue
		}
		if len(candidatesByUID[stat.Uid]) < processCandidatesPerUID {
			candidatesByUID[stat.Uid] = append(candidatesByUID[stat.Uid], pid)
		}
		for _, inode := range inodes {
			paths := processPaths[inode]
			if !slices.Contains(paths, exePath) {
				processPaths[inode] = append(paths, exePath)
			}
		}
	}
	for uid, pids := range candidatesByUID {
		s.updateCandidates(generation, uid, pids, nil)
	}
	return processPaths, nil
}

func readProcessSocketInodes(ctx context.Context, pid int, buffer []byte) ([]uint32, error) {
	fdPath := filepath.Join(pathProc, strconv.Itoa(pid), "fd")
	fds, err := readDirNames(fdPath)
	if err != nil {
		return nil, err
	}
	var inodes []uint32
	for _, fd := range fds {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		n, err := syscall.Readlink(filepath.Join(fdPath, fd), buffer)
		if err != nil {
			continue
		}
		inode, ok := parseSocketInode(buffer[:n])
		if ok {
			inodes = append(inodes, inode)
		}
	}
	return inodes, nil
}

func readProcessExe(pid int) (string, error) {
	exePath, err := os.Readlink(filepath.Join(pathProc, strconv.Itoa(pid), "exe"))
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(exePath, " (deleted)"), nil
}

func readDirNames(path string) ([]string, error) {
	dir, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	return dir.Readdirnames(-1)
}

func parseSocketInode(link []byte) (uint32, bool) {
	const socketPrefix = "socket:["
	if len(link) <= len(socketPrefix) || string(link[:len(socketPrefix)]) != socketPrefix || link[len(link)-1] != ']' {
		return 0, false
	}
	var inode uint64
	for _, char := range link[len(socketPrefix) : len(link)-1] {
		if char < '0' || char > '9' {
			return 0, false
		}
		inode = inode*10 + uint64(char-'0')
		if inode > uint64(^uint32(0)) {
			return 0, false
		}
	}
	return uint32(inode), true
}
