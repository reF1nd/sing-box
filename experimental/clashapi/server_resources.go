package clashapi

import (
	"archive/zip"
	"context"
	"crypto/rand"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/ntp"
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
	var detour adapter.Outbound
	if s.externalUIDownloadDetour != "" {
		outbound, loaded := s.outbound.Outbound(s.externalUIDownloadDetour)
		if !loaded {
			return E.New("detour outbound not found: ", s.externalUIDownloadDetour)
		}
		detour = outbound
	} else {
		outbound := s.outbound.Default()
		detour = outbound
	}
	s.logger.Info("downloading external UI using outbound/", detour.Type(), "[", detour.Tag(), "]")
	httpClient := &http.Client{
		Transport: &http.Transport{
			ForceAttemptHTTP2:   true,
			TLSHandshakeTimeout: C.TCPTimeout,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return detour.DialContext(ctx, network, M.ParseSocksaddr(addr))
			},
			TLSClientConfig: &tls.Config{
				Time:    ntp.TimeFuncFromContext(s.ctx),
				RootCAs: adapter.RootPoolFromContext(s.ctx),
			},
		},
	}
	defer httpClient.CloseIdleConnections()
	request, err := http.NewRequestWithContext(downloadCtx, http.MethodGet, s.externalUIDownloadURL, nil)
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
