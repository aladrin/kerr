//go:build openbsd || linux || freebsd || netbsd || dragonfly || illumos || plan9

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// FTPStore implements pure-Go streaming backups and restores over Explicit FTPS (RFC 4217, default)
// or plain FTP (only when explicitly configured with "tls": false) under "<basePath>/kerr/<client>/",
// using EPSV/PASV and atomic RNFR/RNTO.
type FTPStore struct {
	slot               int
	host               string
	port               int
	user               string
	password           string
	basePath           string
	useTLS             bool
	insecureSkipVerify bool
	sessionCache       tls.ClientSessionCache
}

var _ TargetStore = (*FTPStore)(nil)

func NewFTPStore(slot int, t TargetConfig) (*FTPStore, error) {
	host := strings.TrimSpace(t.Host)
	user := strings.TrimSpace(t.User)
	if host == "" || strings.ContainsAny(host, " \t\r\n\x00") {
		return nil, fmt.Errorf("invalid FTP/FTPS host %q", t.Host)
	}
	if user == "" || strings.ContainsAny(user, "\r\n\x00") {
		return nil, errors.New("FTP/FTPS target requires a non-empty user")
	}
	if strings.ContainsAny(t.Password, "\r\n\x00") {
		return nil, errors.New("invalid control characters in FTP/FTPS password")
	}
	bp := strings.TrimSpace(t.Path)
	if bp == "" {
		bp = "/"
	}
	if strings.ContainsAny(bp, "\\\r\n\x00") {
		return nil, fmt.Errorf("invalid FTP/FTPS path %q", t.Path)
	}

	return &FTPStore{
		slot:               slot,
		host:               host,
		port:               t.EffectivePort(),
		user:               user,
		password:           t.Password,
		basePath:           bp,
		useTLS:             t.UseTLS(),
		insecureSkipVerify: t.InsecureSkipVerify,
		sessionCache:       tls.NewLRUClientSessionCache(32),
	}, nil
}

func (f *FTPStore) Slot() int { return f.slot }

func (f *FTPStore) Driver() string {
	if f.useTLS {
		return TargetTypeFTPS
	}
	return TargetTypeFTP
}

func (f *FTPStore) storageClass() string {
	if f.useTLS {
		return "FTPS"
	}
	return "FTP"
}

func (f *FTPStore) DisplayURI(client string) string {
	scheme := "ftps"
	if !f.useTLS {
		scheme = "ftp"
	}
	hostPart := f.host
	if f.port > 0 && f.port != 21 {
		hostPart = net.JoinHostPort(f.host, strconv.Itoa(f.port))
	}
	if f.user != "" {
		hostPart = f.user + "@" + hostPart
	}
	bp := strings.Trim(f.basePath, "/")
	c := strings.Trim(strings.TrimSpace(client), "/")
	switch {
	case bp != "" && c != "":
		return fmt.Sprintf("%s://%s/%s/%s/%s/", scheme, hostPart, bp, TargetStorageNamespace, c)
	case bp != "":
		return fmt.Sprintf("%s://%s/%s/%s/", scheme, hostPart, bp, TargetStorageNamespace)
	case c != "":
		return fmt.Sprintf("%s://%s/%s/%s/", scheme, hostPart, TargetStorageNamespace, c)
	default:
		return fmt.Sprintf("%s://%s/%s/", scheme, hostPart, TargetStorageNamespace)
	}
}

func (f *FTPStore) tlsConfig() *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         f.host,
		InsecureSkipVerify: f.insecureSkipVerify,
		ClientSessionCache: f.sessionCache,
	}
}

func connDeadlineFromCtx(ctx context.Context, fallback time.Duration) time.Time {
	dl := time.Now().Add(fallback)
	if ctx != nil {
		if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
			return ctxDL
		}
	}
	return dl
}

type ftpSession struct {
	store     *FTPStore
	ctx       context.Context
	conn      net.Conn
	br        *bufio.Reader
	remoteIP  string
	homeDir   string
	closeOnce sync.Once
}

func (s *FTPStore) dialSession(ctx context.Context) (*ftpSession, error) {
	addr := net.JoinHostPort(s.host, strconv.Itoa(s.port))
	dialer := net.Dialer{Timeout: 15 * time.Second, KeepAlive: 15 * time.Second}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("dial %s %s: %w", s.Driver(), addr, err)
	}

	remoteIP := s.host
	if tcpAddr, ok := rawConn.RemoteAddr().(*net.TCPAddr); ok && tcpAddr.IP != nil {
		remoteIP = tcpAddr.IP.String()
	}

	sess := &ftpSession{
		store:    s,
		ctx:      ctx,
		conn:     rawConn,
		br:       bufio.NewReaderSize(rawConn, 16*1024),
		remoteIP: remoteIP,
	}

	ok := false
	defer func() {
		if !ok {
			_ = sess.close()
		}
	}()

	_ = sess.conn.SetDeadline(connDeadlineFromCtx(ctx, 20*time.Second))
	if _, _, err := sess.readExpected(220); err != nil {
		return nil, fmt.Errorf("%s greeting from %s: %w", s.Driver(), addr, err)
	}

	if s.useTLS {
		code, msg, err := sess.cmd("AUTH TLS")
		if err != nil {
			return nil, err
		}
		if code != 234 {
			return nil, fmt.Errorf("FTPS AUTH TLS rejected by %s (%d %s); configure \"tls\": false only if cleartext FTP is intended", addr, code, msg)
		}
		tlsConn := tls.Client(rawConn, s.tlsConfig())
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return nil, fmt.Errorf("FTPS control TLS handshake with %s: %w", addr, err)
		}
		sess.conn = tlsConn
		sess.br = bufio.NewReaderSize(tlsConn, 16*1024)

		if _, err := sess.cmdExpect("PBSZ 0", 200); err != nil {
			return nil, fmt.Errorf("FTPS PBSZ 0: %w", err)
		}
		if _, err := sess.cmdExpect("PROT P", 200); err != nil {
			return nil, fmt.Errorf("FTPS PROT P (encrypted data channel): %w", err)
		}
	}

	uCode, uMsg, err := sess.cmd("USER " + s.user)
	if err != nil {
		return nil, err
	}
	switch uCode {
	case 230:
	case 331:
		if _, err := sess.cmdExpect("PASS "+s.password, 230); err != nil {
			return nil, fmt.Errorf("%s login failed for %s@%s: %w", s.Driver(), s.user, addr, err)
		}
	default:
		return nil, fmt.Errorf("%s USER rejected (%d %s)", s.Driver(), uCode, uMsg)
	}

	if _, err := sess.cmdExpect("TYPE I", 200); err != nil {
		return nil, fmt.Errorf("%s TYPE I: %w", s.Driver(), err)
	}
	_, _, _ = sess.cmd("OPTS UTF8 ON")

	if pwdCode, pwdMsg, pErr := sess.cmd("PWD"); pErr == nil && (pwdCode == 257 || pwdCode == 250) {
		if q1 := strings.IndexByte(pwdMsg, '"'); q1 >= 0 {
			if q2 := strings.IndexByte(pwdMsg[q1+1:], '"'); q2 >= 0 {
				sess.homeDir = pwdMsg[q1+1 : q1+1+q2]
			}
		}
	}
	if sess.homeDir == "" {
		sess.homeDir = "/"
	}

	_ = sess.conn.SetDeadline(time.Time{})
	ok = true
	return sess, nil
}

func (c *ftpSession) close() error {
	var err error
	c.closeOnce.Do(func() {
		if c.ctx == nil || c.ctx.Err() == nil {
			_ = c.conn.SetDeadline(time.Now().Add(3 * time.Second))
			_, _ = io.WriteString(c.conn, "QUIT\r\n")
		}
		err = c.conn.Close()
	})
	return err
}

func (c *ftpSession) readResponse() (int, string, error) {
	line, err := c.br.ReadString('\n')
	if err != nil {
		return 0, "", err
	}
	line = strings.TrimRight(line, "\r\n")
	if len(line) < 3 {
		return 0, line, fmt.Errorf("malformed FTP response %q", line)
	}
	code, err := strconv.Atoi(line[:3])
	if err != nil {
		return 0, line, fmt.Errorf("invalid FTP status code in %q", line)
	}
	if len(line) > 3 && line[3] == '-' {
		prefix := line[:3] + " "
		var full strings.Builder
		full.WriteString(line[4:])
		for {
			next, nErr := c.br.ReadString('\n')
			if nErr != nil {
				return code, full.String(), nErr
			}
			next = strings.TrimRight(next, "\r\n")
			full.WriteByte('\n')
			full.WriteString(next)
			if strings.HasPrefix(next, prefix) {
				break
			}
		}
		return code, full.String(), nil
	}
	msg := ""
	if len(line) > 4 {
		msg = line[4:]
	}
	return code, msg, nil
}

func (c *ftpSession) readExpected(expected ...int) (int, string, error) {
	code, msg, err := c.readResponse()
	if err != nil {
		return code, msg, err
	}
	for _, exp := range expected {
		if code == exp {
			return code, msg, nil
		}
	}
	return code, msg, fmt.Errorf("unexpected FTP status %d: %s", code, msg)
}

func (c *ftpSession) cmd(command string) (int, string, error) {
	if strings.ContainsAny(command, "\r\n\x00") {
		return 0, "", errors.New("disallowed control character in FTP command")
	}
	_ = c.conn.SetDeadline(connDeadlineFromCtx(c.ctx, 30*time.Second))
	defer func() { _ = c.conn.SetDeadline(time.Time{}) }()

	if _, err := io.WriteString(c.conn, command+"\r\n"); err != nil {
		return 0, "", err
	}
	return c.readResponse()
}

func (c *ftpSession) cmdExpect(command string, expected ...int) (string, error) {
	code, msg, err := c.cmd(command)
	if err != nil {
		return "", err
	}
	for _, exp := range expected {
		if code == exp {
			return msg, nil
		}
	}
	return "", fmt.Errorf("FTP %q failed (%d %s)", strings.Fields(command)[0], code, msg)
}

func parseEPSVPort(msg string) (int, error) {
	open := strings.LastIndexByte(msg, '(')
	closeIdx := strings.LastIndexByte(msg, ')')
	if open < 0 || closeIdx <= open+1 {
		return 0, fmt.Errorf("malformed EPSV reply %q", msg)
	}
	inner := msg[open+1 : closeIdx]
	delim := inner[0]
	parts := strings.Split(inner, string(delim))
	if len(parts) < 5 {
		return 0, fmt.Errorf("malformed EPSV tuple %q", inner)
	}
	port, err := strconv.Atoi(parts[3])
	if err != nil || port <= 0 || port > 65535 {
		return 0, fmt.Errorf("invalid EPSV port in %q", inner)
	}
	return port, nil
}

func parsePASVPort(msg string) (int, error) {
	open := strings.LastIndexByte(msg, '(')
	closeIdx := strings.LastIndexByte(msg, ')')
	if open < 0 || closeIdx <= open+1 {
		return 0, fmt.Errorf("malformed PASV reply %q", msg)
	}
	nums := strings.Split(msg[open+1:closeIdx], ",")
	if len(nums) != 6 {
		return 0, fmt.Errorf("malformed PASV tuple %q", msg)
	}
	p1, err1 := strconv.Atoi(strings.TrimSpace(nums[4]))
	p2, err2 := strconv.Atoi(strings.TrimSpace(nums[5]))
	if err1 != nil || err2 != nil {
		return 0, fmt.Errorf("invalid PASV port bytes in %q", msg)
	}
	port := p1*256 + p2
	if port <= 0 || port > 65535 {
		return 0, fmt.Errorf("out-of-range PASV port %d", port)
	}
	return port, nil
}

func (c *ftpSession) negotiatePassivePort() (int, error) {
	code, msg, err := c.cmd("EPSV")
	if err != nil {
		return 0, err
	}
	if code == 229 {
		return parseEPSVPort(msg)
	}
	code, msg, err = c.cmd("PASV")
	if err != nil {
		return 0, err
	}
	if code == 227 {
		return parsePASVPort(msg)
	}
	return 0, fmt.Errorf("passive mode negotiation failed (%d %s)", code, msg)
}

func (c *ftpSession) openDataTransfer(ctx context.Context, transferCmd string) (net.Conn, error) {
	dataPort, err := c.negotiatePassivePort()
	if err != nil {
		return nil, err
	}
	dataAddr := net.JoinHostPort(c.remoteIP, strconv.Itoa(dataPort))
	dialer := net.Dialer{Timeout: 15 * time.Second, KeepAlive: 15 * time.Second}
	tcpConn, err := dialer.DialContext(ctx, "tcp", dataAddr)
	if err != nil {
		return nil, fmt.Errorf("dial FTP passive data port %s: %w", dataAddr, err)
	}

	_ = c.conn.SetDeadline(connDeadlineFromCtx(ctx, 30*time.Second))
	if _, wErr := io.WriteString(c.conn, transferCmd+"\r\n"); wErr != nil {
		_ = tcpConn.Close()
		return nil, wErr
	}
	if _, _, rErr := c.readExpected(125, 150); rErr != nil {
		_ = c.conn.SetDeadline(time.Time{})
		_ = tcpConn.Close()
		return nil, fmt.Errorf("FTP %q rejected: %w", strings.Fields(transferCmd)[0], rErr)
	}
	_ = c.conn.SetDeadline(time.Time{})

	if !c.store.useTLS {
		return tcpConn, nil
	}
	tlsData := tls.Client(tcpConn, c.store.tlsConfig())
	if err := tlsData.HandshakeContext(ctx); err != nil {
		_ = tcpConn.Close()
		return nil, fmt.Errorf("FTPS data TLS handshake failed (verify server passive TLS / session reuse): %w", err)
	}
	return tlsData, nil
}

func (c *ftpSession) resolveBaseDir() string {
	bp := strings.TrimSpace(c.store.basePath)
	if bp == "" || bp == "." {
		return path.Clean(c.homeDir)
	}
	if strings.HasPrefix(bp, "/") {
		return path.Clean(bp)
	}
	return path.Join(c.homeDir, bp)
}

func (c *ftpSession) resolveNamespaceDir() string {
	return path.Join(c.resolveBaseDir(), TargetStorageNamespace)
}

func (c *ftpSession) resolveObjectPath(key string) (string, string, error) {
	parts, _, err := cleanStoreRelKey(key)
	if err != nil {
		return "", "", err
	}
	base := c.resolveNamespaceDir()
	elems := append([]string{base}, parts...)
	full := path.Join(elems...)
	return path.Dir(full), full, nil
}

func (c *ftpSession) ensureDir(absDir string) error {
	clean := path.Clean(absDir)
	if clean == "/" || clean == "." {
		return nil
	}
	if code, _, err := c.cmd("CWD " + clean); err == nil && code == 250 {
		_, _, _ = c.cmd("CWD " + c.homeDir)
		return nil
	}
	segments := strings.Split(strings.Trim(clean, "/"), "/")
	built := ""
	if strings.HasPrefix(clean, "/") {
		built = "/"
	}
	for _, seg := range segments {
		if seg == "" {
			continue
		}
		if built == "/" {
			built = "/" + seg
		} else if built == "" {
			built = seg
		} else {
			built = built + "/" + seg
		}
		code, _, err := c.cmd("CWD " + built)
		if err != nil {
			return err
		}
		if code != 250 {
			mkCode, mkMsg, mkErr := c.cmd("MKD " + built)
			if mkErr != nil {
				return mkErr
			}
			if mkCode != 257 && mkCode != 250 {
				// Re-check CWD in case a concurrent upload created the directory simultaneously.
				if c2, _, _ := c.cmd("CWD " + built); c2 != 250 {
					return fmt.Errorf("FTP MKD %s failed (%d %s)", built, mkCode, mkMsg)
				}
			}
		}
	}
	_, _, _ = c.cmd("CWD " + c.homeDir)
	return nil
}

func (c *ftpSession) querySize(remoteFile string) (int64, bool, error) {
	code, msg, err := c.cmd("SIZE " + remoteFile)
	if err != nil {
		return 0, false, err
	}
	if code == 500 || code == 502 {
		return 0, false, nil // SIZE command unsupported
	}
	if code != 213 {
		return 0, true, fmt.Errorf("FTP SIZE %s failed (%d %s)", remoteFile, code, msg)
	}
	sz, pErr := strconv.ParseInt(strings.TrimSpace(msg), 10, 64)
	if pErr != nil {
		return 0, true, fmt.Errorf("parse FTP SIZE %q: %w", msg, pErr)
	}
	return sz, true, nil
}

func parseFTPMDTM(raw string) time.Time {
	s := strings.TrimSpace(raw)
	if dot := strings.IndexByte(s, '.'); dot >= 0 {
		s = s[:dot]
	}
	if len(s) >= 14 {
		if ts, err := time.ParseInLocation("20060102150405", s[:14], time.UTC); err == nil {
			return ts.Local()
		}
	}
	return time.Time{}
}

func (c *ftpSession) queryModTime(remoteFile string) time.Time {
	code, msg, err := c.cmd("MDTM " + remoteFile)
	if err != nil || code != 213 {
		return time.Time{}
	}
	return parseFTPMDTM(msg)
}

// ProbeReadiness performs a bounded, read-only control-channel login and base-directory CWD check.
func (f *FTPStore) ProbeReadiness(ctx context.Context, _ string) (int, error) {
	probeCtx, cancel := context.WithTimeout(ctx, DefaultTargetProbeTimeout)
	defer cancel()

	sess, err := f.dialSession(probeCtx)
	if err != nil {
		return TargetRankUnreachable, err
	}
	defer sess.close()

	baseDir := sess.resolveBaseDir()
	code, msg, err := sess.cmd("CWD " + baseDir)
	if err != nil {
		return TargetRankUnreachable, err
	}
	if code != 250 {
		return TargetRankUnreachable, fmt.Errorf("%s base path %s unavailable (%d %s)", f.Driver(), baseDir, code, msg)
	}
	return TargetRankReadyHot, nil
}

func (f *FTPStore) TestConnection(ctx context.Context, clientPrefix string) error {
	sess, err := f.dialSession(ctx)
	if err != nil {
		return err
	}
	defer sess.close()

	dir := sess.resolveNamespaceDir()
	c := strings.Trim(strings.TrimSpace(clientPrefix), "/")
	if c != "" {
		if strings.ContainsAny(c, "/\\\r\n\x00") || c == "." || c == ".." {
			return fmt.Errorf("invalid client prefix %q", clientPrefix)
		}
		dir = path.Join(dir, c)
	}
	if err := sess.ensureDir(dir); err != nil {
		return err
	}

	probePath := path.Join(dir, ".kerr_probe_"+randomTempSuffix())
	dc, err := sess.openDataTransfer(ctx, "STOR "+probePath)
	if err != nil {
		return err
	}
	_, wErr := dc.Write([]byte("kerr-probe"))
	cErr := dc.Close()
	if wErr != nil || cErr != nil {
		return fmt.Errorf("%s probe write failed: %v / %v", f.Driver(), wErr, cErr)
	}
	_ = sess.conn.SetDeadline(connDeadlineFromCtx(ctx, 15*time.Second))
	if _, _, err := sess.readExpected(226, 250); err != nil {
		return fmt.Errorf("%s probe completion failed: %w", f.Driver(), err)
	}
	_ = sess.conn.SetDeadline(time.Time{})
	_, _, _ = sess.cmd("DELE " + probePath)
	return nil
}

func (f *FTPStore) cleanupRemoteFile(remoteFile string) {
	cleanCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sess, err := f.dialSession(cleanCtx)
	if err != nil {
		return
	}
	defer sess.close()
	_, _, _ = sess.cmd("DELE " + remoteFile)
}

func (f *FTPStore) UploadArchiveStream(ctx context.Context, key string, body io.Reader) error {
	sess, err := f.dialSession(ctx)
	if err != nil {
		return err
	}
	defer sess.close()

	dir, finalPath, err := sess.resolveObjectPath(key)
	if err != nil {
		return err
	}
	if err := sess.ensureDir(dir); err != nil {
		return err
	}

	tmpPath := path.Join(dir, fmt.Sprintf(".tmp.kerr.%s.%s", path.Base(finalPath), randomTempSuffix()))
	dc, err := sess.openDataTransfer(ctx, "STOR "+tmpPath)
	if err != nil {
		return err
	}

	buf := make([]byte, 256*1024)
	var written int64
	var streamErr error
	for {
		if cErr := ctx.Err(); cErr != nil {
			streamErr = cErr
			break
		}
		n, rErr := body.Read(buf)
		if n > 0 {
			_ = dc.SetWriteDeadline(connDeadlineFromCtx(ctx, 60*time.Second))
			wn, wErr := dc.Write(buf[:n])
			written += int64(wn)
			if wErr != nil {
				streamErr = fmt.Errorf("write %s stream %s: %w", f.Driver(), finalPath, wErr)
				break
			}
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			streamErr = rErr
			break
		}
	}

	_ = dc.SetWriteDeadline(connDeadlineFromCtx(ctx, 30*time.Second))
	dcCloseErr := dc.Close()
	if streamErr != nil {
		f.cleanupRemoteFile(tmpPath)
		return streamErr
	}
	if dcCloseErr != nil {
		f.cleanupRemoteFile(tmpPath)
		return fmt.Errorf("close %s data stream %s: %w", f.Driver(), finalPath, dcCloseErr)
	}

	_ = sess.conn.SetDeadline(connDeadlineFromCtx(ctx, 30*time.Second))
	if _, _, err := sess.readExpected(226, 250); err != nil {
		f.cleanupRemoteFile(tmpPath)
		return fmt.Errorf("%s STOR %s did not complete cleanly: %w", f.Driver(), finalPath, err)
	}
	_ = sess.conn.SetDeadline(time.Time{})

	if remoteSz, supported, szErr := sess.querySize(tmpPath); supported {
		if szErr != nil || remoteSz != written {
			_, _, _ = sess.cmd("DELE " + tmpPath)
			return fmt.Errorf("%s size verification mismatch on %s: remote=%d expected=%d (%v)",
				f.Driver(), finalPath, remoteSz, written, szErr)
		}
	}

	_, _, _ = sess.cmd("DELE " + finalPath)
	if _, err := sess.cmdExpect("RNFR "+tmpPath, 350); err != nil {
		_, _, _ = sess.cmd("DELE " + tmpPath)
		return fmt.Errorf("atomic rename RNFR %s: %w", tmpPath, err)
	}
	if _, err := sess.cmdExpect("RNTO "+finalPath, 250); err != nil {
		_, _, _ = sess.cmd("DELE " + tmpPath)
		return fmt.Errorf("atomic rename RNTO %s: %w", finalPath, err)
	}
	return nil
}

func (f *FTPStore) PutMetadataBytes(ctx context.Context, key string, data []byte) error {
	return f.UploadArchiveStream(ctx, key, bytes.NewReader(data))
}

type ftpStreamReader struct {
	sess       *ftpSession
	dataConn   net.Conn
	eof        bool
	finishOnce sync.Once
	finishErr  error
}

func (r *ftpStreamReader) Read(p []byte) (int, error) {
	if r.eof {
		if r.finishErr != nil {
			return 0, r.finishErr
		}
		return 0, io.EOF
	}
	_ = r.dataConn.SetReadDeadline(time.Now().Add(60 * time.Second))
	n, err := r.dataConn.Read(p)
	if err == io.EOF {
		r.eof = true
		if fErr := r.finish(false); fErr != nil {
			return n, fErr
		}
		return n, io.EOF
	}
	if err != nil {
		_ = r.finish(true)
		return n, err
	}
	return n, nil
}

func (r *ftpStreamReader) finish(abort bool) error {
	r.finishOnce.Do(func() {
		_ = r.dataConn.Close()
		if !abort {
			_ = r.sess.conn.SetDeadline(time.Now().Add(15 * time.Second))
			if _, _, err := r.sess.readExpected(226, 250); err != nil {
				r.finishErr = fmt.Errorf("FTP RETR completion failed: %w", err)
			}
		}
		_ = r.sess.close()
	})
	return r.finishErr
}

func (r *ftpStreamReader) Close() error {
	return r.finish(true)
}

func (f *FTPStore) OpenStream(ctx context.Context, key string) (io.ReadCloser, int64, error) {
	sess, err := f.dialSession(ctx)
	if err != nil {
		return nil, 0, err
	}
	_, fullPath, err := sess.resolveObjectPath(key)
	if err != nil {
		_ = sess.close()
		return nil, 0, err
	}
	sz, _, _ := sess.querySize(fullPath)
	dc, err := sess.openDataTransfer(ctx, "RETR "+fullPath)
	if err != nil {
		_ = sess.close()
		return nil, 0, err
	}
	return &ftpStreamReader{
		sess:     sess,
		dataConn: dc,
	}, sz, nil
}

func (f *FTPStore) GetBytes(ctx context.Context, key string, maxBytes int64) ([]byte, error) {
	rc, _, err := f.OpenStream(ctx, key)
	if err != nil {
		return nil, err
	}
	defer rc.Close()

	var r io.Reader = rc
	if maxBytes > 0 {
		r = io.LimitReader(rc, maxBytes+1)
	}
	buf, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("read %s object %s: %w", f.Driver(), key, err)
	}
	if maxBytes > 0 && int64(len(buf)) > maxBytes {
		return nil, fmt.Errorf("%s object %s exceeds maximum size (%d bytes)", f.Driver(), key, maxBytes)
	}
	return buf, nil
}

func (f *FTPStore) HeadStatus(ctx context.Context, key string) (*ObjectStatus, error) {
	_, cleanKey, err := cleanStoreRelKey(key)
	if err != nil {
		return nil, err
	}
	sess, err := f.dialSession(ctx)
	if err != nil {
		return nil, err
	}
	defer sess.close()

	_, fullPath, err := sess.resolveObjectPath(cleanKey)
	if err != nil {
		return nil, err
	}
	sz, supported, err := sess.querySize(fullPath)
	if err != nil {
		return nil, err
	}
	if !supported {
		return nil, fmt.Errorf("%s server does not support SIZE on %s", f.Driver(), fullPath)
	}
	return &ObjectStatus{
		Key:          cleanKey,
		Size:         sz,
		StorageClass: f.storageClass(),
		LastModified: sess.queryModTime(fullPath),
		GlacierState: GlacierReady,
	}, nil
}

func (f *FTPStore) RequestThaw(ctx context.Context, key string, _ string, _ int32) (string, error) {
	if _, err := f.HeadStatus(ctx, key); err != nil {
		return GlacierUnknown, err
	}
	return GlacierReady, nil
}

func (f *FTPStore) DeleteObject(ctx context.Context, key string) error {
	sess, err := f.dialSession(ctx)
	if err != nil {
		return err
	}
	defer sess.close()

	_, fullPath, err := sess.resolveObjectPath(key)
	if err != nil {
		return err
	}
	code, msg, err := sess.cmd("DELE " + fullPath)
	if err != nil {
		return err
	}
	if code != 250 && code != 550 {
		return fmt.Errorf("%s DELE %s failed (%d %s)", f.Driver(), fullPath, code, msg)
	}
	return nil
}

func (f *FTPStore) DeleteSnapshot(ctx context.Context, meta ArchiveMeta) error {
	sess, err := f.dialSession(ctx)
	if err != nil {
		return err
	}
	defer sess.close()

	var firstErr error
	for _, k := range []string{meta.DataKey, meta.DataHMAC, meta.ListKey, meta.ListHMAC} {
		_, fullPath, rErr := sess.resolveObjectPath(k)
		if rErr != nil {
			if firstErr == nil {
				firstErr = rErr
			}
			continue
		}
		code, msg, cErr := sess.cmd("DELE " + fullPath)
		if cErr != nil && firstErr == nil {
			firstErr = cErr
		} else if code != 250 && code != 550 && firstErr == nil {
			firstErr = fmt.Errorf("%s DELE %s failed (%d %s)", f.Driver(), fullPath, code, msg)
		}
	}
	return firstErr
}

type ftpDirEntry struct {
	name    string
	isDir   bool
	size    int64
	modTime time.Time
}

func parseMLSDLine(line string) (ftpDirEntry, bool) {
	idx := strings.IndexByte(line, ' ')
	if idx <= 0 || idx+1 >= len(line) {
		return ftpDirEntry{}, false
	}
	factsPart := line[:idx]
	name := path.Base(strings.TrimSpace(line[idx+1:]))
	if name == "" || name == "." || name == ".." {
		return ftpDirEntry{}, false
	}
	var ent ftpDirEntry
	ent.name = name
	for _, fact := range strings.Split(factsPart, ";") {
		if fact == "" {
			continue
		}
		kv := strings.SplitN(fact, "=", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(kv[0]))
		v := strings.TrimSpace(kv[1])
		switch k {
		case "type":
			lv := strings.ToLower(v)
			if lv == "cdir" || lv == "pdir" {
				return ftpDirEntry{}, false
			}
			ent.isDir = (lv == "dir")
		case "size":
			ent.size, _ = strconv.ParseInt(v, 10, 64)
		case "modify":
			ent.modTime = parseFTPMDTM(v)
		}
	}
	return ent, true
}

func (c *ftpSession) readListingLines(ctx context.Context, cmdLine string) ([]string, error) {
	dc, err := c.openDataTransfer(ctx, cmdLine)
	if err != nil {
		return nil, err
	}
	_ = dc.SetReadDeadline(connDeadlineFromCtx(ctx, 45*time.Second))
	raw, readErr := io.ReadAll(io.LimitReader(dc, 32*1024*1024))
	_ = dc.Close()

	_ = c.conn.SetDeadline(connDeadlineFromCtx(ctx, 15*time.Second))
	_, _, completeErr := c.readExpected(226, 250)
	_ = c.conn.SetDeadline(time.Time{})

	if readErr != nil {
		return nil, readErr
	}
	if completeErr != nil {
		return nil, completeErr
	}
	var lines []string
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r\n")
		if strings.TrimSpace(line) != "" {
			lines = append(lines, line)
		}
	}
	return lines, sc.Err()
}

func (f *FTPStore) listClientsInSession(ctx context.Context, sess *ftpSession) ([]string, error) {
	base := sess.resolveNamespaceDir()
	code, _, err := sess.cmd("CWD " + base)
	if err != nil {
		return nil, err
	}
	if code != 250 {
		return nil, nil
	}
	defer func() { _, _, _ = sess.cmd("CWD " + sess.homeDir) }()

	var clients []string
	if lines, mErr := sess.readListingLines(ctx, "MLSD"); mErr == nil {
		for _, ln := range lines {
			ent, ok := parseMLSDLine(ln)
			if ok && ent.isDir && !strings.HasPrefix(ent.name, ".") && !strings.HasPrefix(ent.name, "_") {
				clients = append(clients, ent.name)
			}
		}
		sort.Strings(clients)
		return clients, nil
	}

	// Fallback for servers without MLSD (such as vsftpd): NLST + CWD directory check.
	lines, err := sess.readListingLines(ctx, "NLST")
	if err != nil {
		return nil, nil
	}
	for _, raw := range lines {
		name := path.Base(strings.TrimSpace(raw))
		if name == "" || name == "." || name == ".." || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
			continue
		}
		if strings.HasSuffix(name, ".dat") || strings.HasSuffix(name, ".hmac") || strings.HasSuffix(name, ".zst") {
			continue
		}
		if cCode, _, cErr := sess.cmd("CWD " + path.Join(base, name)); cErr == nil && cCode == 250 {
			clients = append(clients, name)
			_, _, _ = sess.cmd("CWD " + base)
		}
	}
	sort.Strings(clients)
	return clients, nil
}

func (f *FTPStore) ListClients(ctx context.Context) ([]string, error) {
	sess, err := f.dialSession(ctx)
	if err != nil {
		return nil, err
	}
	defer sess.close()
	return f.listClientsInSession(ctx, sess)
}

func (f *FTPStore) ListObjects(ctx context.Context, client string, storageClassFilter string) ([]ObjectStatus, error) {
	cleanClient := strings.Trim(strings.TrimSpace(client), "/")
	if cleanClient == "" || strings.ContainsAny(cleanClient, "/\\\r\n\x00") || cleanClient == "." || cleanClient == ".." {
		return nil, fmt.Errorf("invalid client identifier %q", client)
	}

	sess, err := f.dialSession(ctx)
	if err != nil {
		return nil, err
	}
	defer sess.close()

	clientDir := path.Join(sess.resolveNamespaceDir(), cleanClient)
	code, _, err := sess.cmd("CWD " + clientDir)
	if err != nil {
		return nil, err
	}
	if code != 250 {
		return nil, nil
	}

	var entries []ftpDirEntry
	if lines, mErr := sess.readListingLines(ctx, "MLSD"); mErr == nil {
		for _, ln := range lines {
			if ent, ok := parseMLSDLine(ln); ok && !ent.isDir && !strings.HasPrefix(ent.name, ".") {
				entries = append(entries, ent)
			}
		}
	} else {
		// Fallback for vsftpd / non-MLSD daemons: NLST + SIZE + MDTM.
		lines, nErr := sess.readListingLines(ctx, "NLST")
		if nErr != nil {
			return nil, nil
		}
		for _, raw := range lines {
			name := path.Base(strings.TrimSpace(raw))
			if name == "" || name == "." || name == ".." || strings.HasPrefix(name, ".") {
				continue
			}
			sz, supported, szErr := sess.querySize(name)
			if szErr != nil || !supported {
				continue
			}
			entries = append(entries, ftpDirEntry{
				name:    name,
				size:    sz,
				modTime: sess.queryModTime(name),
			})
		}
	}

	scName := f.storageClass()
	var results []ObjectStatus
	for _, ent := range entries {
		relKey := cleanClient + "/" + ent.name
		if !matchNonS3StorageClassFilter(relKey, scName, storageClassFilter) {
			continue
		}
		results = append(results, ObjectStatus{
			Key:          relKey,
			Size:         ent.size,
			StorageClass: scName,
			LastModified: ent.modTime,
			GlacierState: GlacierReady,
		})
	}
	sort.Slice(results, func(i, j int) bool { return results[i].Key < results[j].Key })
	return results, nil
}

func (f *FTPStore) ListSnapshots(ctx context.Context, client string, knownMounts []MountInfo, _ bool) ([]SnapshotRecord, error) {
	objs, err := f.ListObjects(ctx, client, "ALL")
	if err != nil {
		return nil, err
	}
	return BuildSnapshotRecords(f.slot, f.DisplayURI(client), client, objs, knownMounts), nil
}

func (f *FTPStore) scanClientIncompleteInSession(ctx context.Context, sess *ftpSession, cleanClient string) ([]IncompleteUpload, error) {
	clientDir := path.Join(sess.resolveNamespaceDir(), cleanClient)
	code, _, err := sess.cmd("CWD " + clientDir)
	if err != nil {
		return nil, err
	}
	if code != 250 {
		return nil, nil
	}
	defer func() { _, _, _ = sess.cmd("CWD " + sess.homeDir) }()

	var entries []ftpDirEntry
	if lines, mErr := sess.readListingLines(ctx, "MLSD"); mErr == nil {
		for _, ln := range lines {
			if ent, ok := parseMLSDLine(ln); ok && !ent.isDir && isKerrOrphanTempName(ent.name) {
				entries = append(entries, ent)
			}
		}
	} else {
		lines, nErr := sess.readListingLines(ctx, "NLST -a")
		if nErr != nil {
			lines, nErr = sess.readListingLines(ctx, "NLST")
		}
		if nErr != nil {
			return nil, nil
		}
		seen := make(map[string]struct{})
		for _, raw := range lines {
			name := path.Base(strings.TrimSpace(raw))
			if !isKerrOrphanTempName(name) {
				continue
			}
			if _, dup := seen[name]; dup {
				continue
			}
			seen[name] = struct{}{}
			sz, _, _ := sess.querySize(name)
			entries = append(entries, ftpDirEntry{
				name:    name,
				size:    sz,
				modTime: sess.queryModTime(name),
			})
		}
	}

	scName := f.storageClass() + "_TMP"
	uidLabel := strings.ToLower(f.Driver()) + "-temp"
	var out []IncompleteUpload
	for _, ent := range entries {
		out = append(out, IncompleteUpload{
			Key:          cleanClient + "/" + ent.name,
			UploadID:     uidLabel,
			StorageClass: scName,
			Initiated:    ent.modTime,
			Parts:        1,
			Size:         ent.size,
		})
	}
	return out, nil
}

func (f *FTPStore) listIncompleteInSession(ctx context.Context, sess *ftpSession, client string) ([]IncompleteUpload, error) {
	cleanClient := strings.Trim(strings.TrimSpace(client), "/")
	var clients []string
	if cleanClient == "" {
		var err error
		clients, err = f.listClientsInSession(ctx, sess)
		if err != nil {
			return nil, err
		}
	} else {
		if strings.ContainsAny(cleanClient, "/\\\r\n\x00") || cleanClient == "." || cleanClient == ".." {
			return nil, fmt.Errorf("invalid client identifier %q", client)
		}
		clients = []string{cleanClient}
	}

	var results []IncompleteUpload
	for _, c := range clients {
		items, err := f.scanClientIncompleteInSession(ctx, sess, c)
		if err != nil {
			return nil, err
		}
		results = append(results, items...)
	}
	sortIncompleteUploads(results)
	return results, nil
}

func (f *FTPStore) ListIncompleteUploads(ctx context.Context, client string) ([]IncompleteUpload, error) {
	sess, err := f.dialSession(ctx)
	if err != nil {
		return nil, err
	}
	defer sess.close()
	return f.listIncompleteInSession(ctx, sess, client)
}

func (f *FTPStore) PruneIncompleteUploads(ctx context.Context, client string, minAge time.Duration) ([]IncompleteUpload, error) {
	sess, err := f.dialSession(ctx)
	if err != nil {
		return nil, err
	}
	defer sess.close()

	uploads, err := f.listIncompleteInSession(ctx, sess, client)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	var reaped []IncompleteUpload
	var firstErr error
	for _, u := range uploads {
		if minAge > 0 && (u.Initiated.IsZero() || now.Sub(u.Initiated) < minAge) {
			continue
		}
		_, fullPath, rErr := sess.resolveObjectPath(u.Key)
		if rErr != nil || !isKerrOrphanTempName(path.Base(fullPath)) {
			continue
		}
		code, msg, cErr := sess.cmd("DELE " + fullPath)
		if cErr != nil {
			if firstErr == nil {
				firstErr = cErr
			}
			continue
		}
		if code != 250 && code != 550 {
			if firstErr == nil {
				firstErr = fmt.Errorf("%s DELE %s failed (%d %s)", f.Driver(), fullPath, code, msg)
			}
			continue
		}
		reaped = append(reaped, u)
	}
	return reaped, firstErr
}
