package rule

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"io/fs"
	"path/filepath"
	"strings"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/service/filemanager"
)

var _ adapter.RuleSet = (*LocalRuleSet)(nil)

type LocalRuleSet struct {
	abstractRuleSet
	reloadAccess sync.Mutex
	lastHash     [32]byte
	hasHash      bool
}

func NewLocalRuleSet(ctx context.Context, logger logger.ContextLogger, tag string, options option.RuleSet) (*LocalRuleSet, error) {
	ruleSet := &LocalRuleSet{
		abstractRuleSet: abstractRuleSet{
			ctx:    ctx,
			logger: logger,
			tag:    tag,
			sType:  options.Type,
			format: options.Format,
		},
	}
	if options.Type == C.RuleSetTypeInline {
		ruleSet.format = C.RuleSetFormatSource
		if len(options.InlineOptions.Rules) == 0 {
			return nil, E.New("empty inline rule-set")
		}
		err := ruleSet.reloadRules(options.InlineOptions.Rules, ruleSet)
		if err != nil {
			return nil, err
		}
	} else {
		path, err := ruleSet.getPath(ctx, strings.ReplaceAll(options.Path, C.RuleSetTagPlaceholder, tag))
		if err != nil {
			return nil, err
		}
		ruleSet.path = path
		err = ruleSet.reloadFile()
		if err != nil {
			return nil, err
		}
	}
	return ruleSet, nil
}

func (s *LocalRuleSet) StartContext(ctx context.Context, startContext *adapter.HTTPStartContext) error {
	return nil
}

func (s *LocalRuleSet) updateOnce() {
	s.reloadAccess.Lock()
	defer s.reloadAccess.Unlock()
	s.updateOnceLocked()
}

func (s *LocalRuleSet) updateOnceLocked() {
	err := s.reloadFileLocked()
	if err != nil {
		s.logger.ErrorContext(log.ContextWithNewID(context.Background()), E.Cause(err, "reload rule-set ", s.tag))
	} else {
		s.Cleanup()
	}
}

func (s *LocalRuleSet) reloadIfChanged() {
	s.reloadAccess.Lock()
	defer s.reloadAccess.Unlock()
	if s.hasHash {
		file, err := filemanager.Open(s.ctx, s.path)
		if err != nil {
			s.updateOnceLocked()
			return
		}
		hasher := sha256.New()
		_, copyErr := io.Copy(hasher, file)
		info, statErr := file.Stat()
		closeErr := file.Close()
		if copyErr == nil && statErr == nil && closeErr == nil {
			var sum [32]byte
			copy(sum[:], hasher.Sum(nil))
			if sum == s.lastHash {
				s.setUpdatedTime(info.ModTime())
				return
			}
		}
	}
	s.updateOnceLocked()
}

func (s *LocalRuleSet) reloadFile() error {
	s.reloadAccess.Lock()
	defer s.reloadAccess.Unlock()
	return s.reloadFileLocked()
}

func (s *LocalRuleSet) reloadFileLocked() error {
	file, err := filemanager.Open(s.ctx, s.path)
	if err != nil {
		return err
	}
	defer file.Close()
	hasher := sha256.New()
	err = s.loadReader(io.TeeReader(file, hasher), s)
	if err != nil {
		return err
	}
	if _, err = io.Copy(hasher, file); err != nil {
		return err
	}
	info, err := file.Stat()
	if err != nil {
		return err
	}
	copy(s.lastHash[:], hasher.Sum(nil))
	s.hasHash = true
	s.setUpdatedTime(info.ModTime())
	return nil
}

func (s *LocalRuleSet) getPath(ctx context.Context, path string) (string, error) {
	if path == "" {
		path = s.tag
		switch s.format {
		case C.RuleSetFormatSource, "":
			path += ".json"
		case C.RuleSetFormatBinary:
			path += ".srs"
		}
	}
	path = filemanager.BasePath(ctx, path)
	path, _ = filepath.Abs(path)
	info, err := filemanager.Stat(ctx, path)
	if err == nil && info.IsDir() {
		return "", E.New("rule_set path is a directory: ", path)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", E.Cause(err, "check rule-set path")
	}
	return path, nil
}

func (s *LocalRuleSet) Update(ctx context.Context) error {
	return nil
}

func (s *LocalRuleSet) Close() error {
	s.clearContent()
	return nil
}
