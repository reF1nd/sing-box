package clashapi

import (
	"archive/zip"
	"context"
	"crypto/rand"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/experimental/deprecated"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"
)

const defaultExternalUIDownloadURL = "https://github.com/MetaCubeX/Yacd-meta/archive/gh-pages.zip"

func (s *Server) checkAndDownloadExternalUI(ctx context.Context, update bool) error {
	s.updateAccess.Lock()
	defer s.updateAccess.Unlock()
	if err := s.ctx.Err(); err != nil {
		return err
	}
	if ctx == nil {
		ctx = s.ctx
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.externalUI == "" {
		return nil
	}
	entries, err := filemanager.ReadDir(s.ctx, s.externalUI)
	if err != nil {
		filemanager.MkdirAll(s.ctx, s.externalUI, 0o755)
	}
	if len(entries) != 0 && s.lastUpdated.IsZero() {
		info, err := filemanager.Stat(s.ctx, s.externalUI)
		if err != nil {
			return E.Cause(err, "read external UI directory metadata")
		}
		s.lastUpdated = info.ModTime()
	}
	if len(entries) == 0 || update {
		if len(entries) == 0 && s.lastEtag != "" {
			s.lastEtag = ""
		}
		err = s.downloadExternalUI(ctx)
		if err != nil {
			s.logger.Error("download external UI error: ", err)
			return err
		}
	}
	return nil
}

func (s *Server) downloadExternalUI(ctx context.Context) error {
	if ctx == nil {
		ctx = s.ctx
	}
	downloadCtx := ctx
	if ctx != s.ctx {
		var cancel context.CancelFunc
		downloadCtx, cancel = context.WithCancel(ctx)
		stop := context.AfterFunc(s.ctx, cancel)
		defer stop()
		defer cancel()
	}
	transport := s.externalUITransport
	if transport == nil {
		var err error
		transport, err = s.resolveExternalUITransport()
		if err != nil {
			return E.Cause(err, "create external UI http client")
		}
	}
	httpClient := &http.Client{Transport: transport}
	defer httpClient.CloseIdleConnections()
	s.logger.Info("downloading external UI")
	request, err := http.NewRequestWithContext(interrupt.ContextWithIsResourceDownload(downloadCtx, true), http.MethodGet, s.externalUIDownloadURL, nil)
	if err != nil {
		return err
	}
	if s.lastEtag != "" {
		request.Header.Set("If-None-Match", s.lastEtag)
	}
	response, err := httpClient.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusOK:
	case http.StatusNotModified:
		s.lastUpdated = time.Now()
		if s.cacheFile != nil {
			if savedExternalUI := s.cacheFile.LoadExternalUI("ExternalUI"); savedExternalUI != nil {
				savedExternalUI.LastUpdated = s.lastUpdated
				savedExternalUI.URLHash = s.externalUIDownloadURLHash[:]
				err = s.cacheFile.SaveExternalUI("ExternalUI", savedExternalUI)
				if err != nil {
					s.logger.Error("save external UI updated time: ", err)
					return nil
				}
			}
		}
		s.logger.Info("update external UI: not modified")
		return nil
	default:
		return E.New("download external UI failed: ", response.Status)
	}
	err = s.installExternalUI(response.Body)
	if err != nil {
		return err
	}
	s.lastEtag = response.Header.Get("Etag")
	s.lastUpdated = time.Now()
	if s.cacheFile != nil {
		err = s.cacheFile.SaveExternalUI("ExternalUI", &adapter.SavedBinary{
			LastEtag:    s.lastEtag,
			LastUpdated: s.lastUpdated,
			URLHash:     s.externalUIDownloadURLHash[:],
		})
		if err != nil {
			s.logger.Error("save external UI cache file: ", err)
		}
	}
	s.logger.Info("updated external UI")
	return nil
}

func (s *Server) installExternalUI(body io.Reader) error {
	output := filepath.Clean(s.externalUI)
	suffix := rand.Text()
	staging := output + ".update-" + suffix
	backup := output + ".backup-" + suffix
	if err := filemanager.MkdirAll(s.ctx, staging, 0o755); err != nil {
		return err
	}
	defer filemanager.RemoveAll(s.ctx, staging)
	if err := s.downloadZIP(body, staging); err != nil {
		return err
	}
	if err := filemanager.Rename(s.ctx, output, backup); err != nil {
		return err
	}
	if err := filemanager.Rename(s.ctx, staging, output); err != nil {
		if restoreErr := filemanager.Rename(s.ctx, backup, output); restoreErr != nil {
			return E.Errors(err, E.Cause(restoreErr, "restore external UI from ", backup))
		}
		return err
	}
	return filemanager.RemoveAll(s.ctx, backup)
}

func (s *Server) resolveExternalUITransport() (adapter.HTTPTransport, error) {
	httpClientManager := service.FromContext[adapter.HTTPClientManager](s.ctx)
	if httpClientManager == nil {
		return nil, E.New("missing HTTP client manager")
	}
	contextLogger := s.logger.(log.ContextLogger)
	if s.externalUIHTTPClient != nil && !s.externalUIHTTPClient.IsEmpty() {
		if s.externalUIDownloadDetour != "" { //nolint:staticcheck
			return nil, E.New("external_ui_http_client conflicts with deprecated external_ui_download_detour field")
		}
		return httpClientManager.ResolveTransport(s.ctx, contextLogger, *s.externalUIHTTPClient)
	}
	if s.externalUIDownloadDetour != "" { //nolint:staticcheck
		deprecated.Report(s.ctx, deprecated.OptionLegacyClashAPIExternalUIDownloadDetour)
		return httpClientManager.ResolveTransport(s.ctx, contextLogger, option.HTTPClientOptions{
			DialerOptions: option.DialerOptions{
				Detour: option.OutboundReference{Tag: s.externalUIDownloadDetour}, //nolint:staticcheck
			},
			DisableEmptyDirectCheck: true,
		})
	}
	defaultTransport := httpClientManager.DefaultTransport()
	if defaultTransport == nil {
		return nil, E.New("default http client transport is not initialized")
	}
	return defaultTransport, nil
}

func (s *Server) downloadZIP(body io.Reader, output string) error {
	tempFile, err := filemanager.CreateTemp(s.ctx, "external-ui-*.zip")
	if err != nil {
		return err
	}
	tempZipPath := tempFile.Name()
	defer filemanager.Remove(s.ctx, tempZipPath)
	_, err = io.Copy(tempFile, body)
	closeErr := tempFile.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	reader, err := zip.OpenReader(tempZipPath)
	if err != nil {
		return err
	}
	defer reader.Close()
	output = filepath.Clean(output)
	trimDir := zipIsInSingleDirectory(reader.File)
	for _, file := range reader.File {
		if file.FileInfo().IsDir() {
			continue
		}
		pathElements := strings.Split(file.Name, "/")
		if trimDir {
			pathElements = pathElements[1:]
		}
		if len(pathElements) == 0 {
			continue
		}
		relativePath := filepath.Join(pathElements...)
		if !filepath.IsLocal(relativePath) {
			return E.New("invalid external UI archive entry: ", file.Name)
		}
		savePath := filepath.Join(output, relativePath)
		err = filemanager.MkdirAll(s.ctx, filepath.Dir(savePath), 0o755)
		if err != nil {
			return err
		}
		err = downloadZIPEntry(s.ctx, file, savePath)
		if err != nil {
			return err
		}
	}
	return nil
}

func downloadZIPEntry(ctx context.Context, zipFile *zip.File, savePath string) error {
	saveFile, err := filemanager.Create(ctx, savePath)
	if err != nil {
		return err
	}
	defer saveFile.Close()
	reader, err := zipFile.Open()
	if err != nil {
		return err
	}
	defer reader.Close()
	return common.Error(io.Copy(saveFile, reader))
}

func zipIsInSingleDirectory(files []*zip.File) bool {
	var singleDirectory string
	for _, file := range files {
		if file.FileInfo().IsDir() {
			continue
		}
		pathElements := strings.Split(file.Name, "/")
		if len(pathElements) < 2 {
			return false
		}
		if singleDirectory == "" {
			singleDirectory = pathElements[0]
		} else if singleDirectory != pathElements[0] {
			return false
		}
	}
	return singleDirectory != ""
}
