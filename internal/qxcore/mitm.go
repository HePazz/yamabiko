// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package qxcore

import (
	"bufio"
	"bytes"
	"container/list"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

// RewriteAction 描述命中的 HTTP Rewrite 动作类型
type RewriteAction string

const (
	RewriteReject    RewriteAction = "reject"
	RewriteReject200 RewriteAction = "reject-200"
	Rewrite302       RewriteAction = "302"
	Rewrite307       RewriteAction = "307"
	RewriteHeader    RewriteAction = "header"
	RewriteBody      RewriteAction = "body"
)

// RewriteRule 兼容圈 X 风格的 URL 重写规则
type RewriteRule struct {
	Pattern     *regexp.Regexp
	Action      RewriteAction
	Target      string // 302/307 目标 URL 或替换内容
	HeaderKey   string
	HeaderValue string
	BodyFind    *regexp.Regexp
	BodyReplace string
}

// MITMConfig 定义 MITM 解密器配置
type MITMConfig struct {
	Enabled        bool
	Hostnames      []string // 白名单域名（支持 *.example.com）
	MaxCertCache   int      // 叶子证书 LRU 上限，默认 64（控内存）
	MaxBodyBytes   int64    // 单次响应体最大缓冲，默认 512KB
	CAPEM          []byte
	CAKeyPEM       []byte
	SkipMediaTypes []string
}

// MITMEngine 实现按需 TLS SNI 嗅探、动态证书签发与 HTTP 重写
type MITMEngine struct {
	cfg      MITMConfig
	guard    *MemGuard
	caCert   *x509.Certificate
	caKey    *ecdsa.PrivateKey
	caPEM    []byte
	caKeyPEM []byte

	mu       sync.Mutex
	certLRU  *list.List
	certMap  map[string]*list.Element
	rewrites []RewriteRule
}

type certCacheEntry struct {
	host string
	cert *tls.Certificate
}

// NewMITMEngine 创建 MITM 引擎；若未提供 CA 则自动生成轻量级 ECDSA P-256 根证书
func NewMITMEngine(cfg MITMConfig, guard *MemGuard) (*MITMEngine, error) {
	if cfg.MaxCertCache <= 0 {
		cfg.MaxCertCache = 64
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = 512 << 10
	}
	if len(cfg.SkipMediaTypes) == 0 {
		cfg.SkipMediaTypes = []string{"video/", "audio/", "application/octet-stream"}
	}

	e := &MITMEngine{
		cfg:     cfg,
		guard:   guard,
		certLRU: list.New(),
		certMap: make(map[string]*list.Element),
	}

	if len(cfg.CAPEM) > 0 && len(cfg.CAKeyPEM) > 0 {
		if err := e.loadCA(cfg.CAPEM, cfg.CAKeyPEM); err != nil {
			return nil, err
		}
	} else {
		if err := e.generateCA(); err != nil {
			return nil, err
		}
	}
	return e, nil
}

// ExportCAPEM 导出根证书 PEM，供 Windows / iOS 安装信任
func (e *MITMEngine) ExportCAPEM() []byte {
	return bytes.Clone(e.caPEM)
}

// AddRewrite 注册一条 HTTP 重写规则
func (e *MITMEngine) AddRewrite(r RewriteRule) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.rewrites = append(e.rewrites, r)
}

// MatchHostname 判断 SNI 域名是否命中 MITM 白名单（仅白名单解密，保护 iOS 内存）
func (e *MITMEngine) MatchHostname(host string) bool {
	if !e.cfg.Enabled || host == "" {
		return false
	}
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	for _, pat := range e.cfg.Hostnames {
		p := strings.ToLower(strings.TrimSpace(pat))
		if p == "" {
			continue
		}
		if p == "*" || p == h {
			return true
		}
		if strings.HasPrefix(p, "*.") {
			suffix := p[1:] // ".example.com"
			if strings.HasSuffix(h, suffix) || h == p[2:] {
				return true
			}
		}
	}
	return false
}

func (e *MITMEngine) generateCA() error {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "Yamabiko Local MITM CA",
			Organization: []string{"Yamabiko"},
		},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return err
	}
	caCert, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return err
	}
	e.caCert = caCert
	e.caKey = priv
	e.caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	e.caKeyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return nil
}

func (e *MITMEngine) loadCA(certPEM, keyPEM []byte) error {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return errors.New("qxcore: invalid CA cert PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	kblock, _ := pem.Decode(keyPEM)
	if kblock == nil {
		return errors.New("qxcore: invalid CA key PEM")
	}
	key, err := x509.ParseECPrivateKey(kblock.Bytes)
	if err != nil {
		return err
	}
	e.caCert = cert
	e.caKey = key
	e.caPEM = bytes.Clone(certPEM)
	e.caKeyPEM = bytes.Clone(keyPEM)
	return nil
}

// GetOrIssueCert 从 LRU 获取或动态签发域名叶子证书
func (e *MITMEngine) GetOrIssueCert(host string) (*tls.Certificate, error) {
	host = strings.ToLower(strings.TrimSpace(host))
	e.mu.Lock()
	if elem, ok := e.certMap[host]; ok {
		e.certLRU.MoveToFront(elem)
		cert := elem.Value.(*certCacheEntry).cert
		e.mu.Unlock()
		return cert, nil
	}
	e.mu.Unlock()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    now.Add(-1 * time.Hour),
		NotAfter:     now.Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, e.caCert, &priv.PublicKey, e.caKey)
	if err != nil {
		return nil, err
	}
	tlsCert := &tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if elem, ok := e.certMap[host]; ok {
		e.certLRU.MoveToFront(elem)
		return elem.Value.(*certCacheEntry).cert, nil
	}
	elem := e.certLRU.PushFront(&certCacheEntry{host: host, cert: tlsCert})
	e.certMap[host] = elem
	for e.certLRU.Len() > e.cfg.MaxCertCache {
		tail := e.certLRU.Back()
		if tail == nil {
			break
		}
		e.certLRU.Remove(tail)
		delete(e.certMap, tail.Value.(*certCacheEntry).host)
	}
	return tlsCert, nil
}

// InterceptConn 接管客户端 TCP 连接：先嗅探 TLS SNI，若未命中白名单或内存超限则原样透传
func (e *MITMEngine) InterceptConn(clientConn net.Conn, upstreamDial func(network, addr string) (net.Conn, error), targetAddr string) error {
	sni, bufferedConn, isTLS := PeekClientHelloSNI(clientConn)
	if !isTLS || !e.MatchHostname(sni) || (e.guard != nil && !e.guard.AllowMITM()) {
		upConn, err := upstreamDial("tcp", targetAddr)
		if err != nil {
			return err
		}
		defer upConn.Close()
		return pipeBidirectional(bufferedConn, upConn)
	}

	leafCert, err := e.GetOrIssueCert(sni)
	if err != nil {
		return err
	}

	// 与客户端完成 TLS 握手
	srvTLS := tls.Server(bufferedConn, &tls.Config{
		Certificates: []tls.Certificate{*leafCert},
		NextProtos:   []string{"http/1.1"},
	})
	if err := srvTLS.Handshake(); err != nil {
		return err
	}
	defer srvTLS.Close()

	// 向目标服务器建立真实 TLS 连接
	rawUp, err := upstreamDial("tcp", targetAddr)
	if err != nil {
		return err
	}
	upTLS := tls.Client(rawUp, &tls.Config{
		ServerName: sni,
		NextProtos: []string{"http/1.1"},
	})
	if err := upTLS.Handshake(); err != nil {
		rawUp.Close()
		return err
	}
	defer upTLS.Close()

	return e.proxyHTTP(srvTLS, upTLS, sni)
}

func (e *MITMEngine) proxyHTTP(client io.ReadWriter, upstream io.ReadWriter, host string) error {
	cliBr := bufio.NewReaderSize(client, 8192)
	upBr := bufio.NewReaderSize(upstream, 8192)

	for {
		req, err := http.ReadRequest(cliBr)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if req.URL.Scheme == "" {
			req.URL.Scheme = "https"
		}
		if req.URL.Host == "" {
			req.URL.Host = host
		}
		fullURL := req.URL.String()

		if resp := e.applyRequestRewrites(req, fullURL); resp != nil {
			if werr := resp.Write(client); werr != nil {
				req.Body.Close()
				return werr
			}
			req.Body.Close()
			if req.Close {
				return nil
			}
			continue
		}

		if werr := req.Write(upstream); werr != nil {
			req.Body.Close()
			return werr
		}
		req.Body.Close()

		resp, err := http.ReadResponse(upBr, req)
		if err != nil {
			return err
		}
		e.applyResponseRewrites(resp, fullURL)
		werr := resp.Write(client)
		resp.Body.Close()
		if werr != nil {
			return werr
		}
		if req.Close || resp.Close {
			return nil
		}
	}
}

func (e *MITMEngine) applyRequestRewrites(req *http.Request, fullURL string) *http.Response {
	e.mu.Lock()
	rules := append([]RewriteRule(nil), e.rewrites...)
	e.mu.Unlock()

	for _, r := range rules {
		if r.Pattern == nil || !r.Pattern.MatchString(fullURL) {
			continue
		}
		switch r.Action {
		case RewriteReject:
			return &http.Response{
				StatusCode: http.StatusForbidden,
				Status:     "403 Forbidden",
				Proto:      "HTTP/1.1",
				ProtoMajor: 1,
				ProtoMinor: 1,
				Header:     http.Header{"Connection": []string{"close"}},
				Body:       io.NopCloser(strings.NewReader("")),
				Close:      true,
			}
		case RewriteReject200:
			return &http.Response{
				StatusCode: http.StatusOK,
				Status:     "200 OK",
				Proto:      "HTTP/1.1",
				ProtoMajor: 1,
				ProtoMinor: 1,
				Header:     http.Header{"Content-Type": []string{"text/plain"}},
				Body:       io.NopCloser(strings.NewReader("")),
			}
		case Rewrite302, Rewrite307:
			code := http.StatusFound
			if r.Action == Rewrite307 {
				code = http.StatusTemporaryRedirect
			}
			loc := r.Pattern.ReplaceAllString(fullURL, r.Target)
			return &http.Response{
				StatusCode: code,
				Status:     fmt.Sprintf("%d %s", code, http.StatusText(code)),
				Proto:      "HTTP/1.1",
				ProtoMajor: 1,
				ProtoMinor: 1,
				Header:     http.Header{"Location": []string{loc}},
				Body:       io.NopCloser(strings.NewReader("")),
			}
		case RewriteHeader:
			if r.HeaderKey != "" {
				if r.HeaderValue == "" {
					req.Header.Del(r.HeaderKey)
				} else {
					req.Header.Set(r.HeaderKey, r.HeaderValue)
				}
			}
		}
	}
	return nil
}

func (e *MITMEngine) applyResponseRewrites(resp *http.Response, fullURL string) {
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	for _, skip := range e.cfg.SkipMediaTypes {
		if strings.HasPrefix(ct, skip) {
			return // 音视频及二进制流直接跳过，防止内存爆掉
		}
	}
	if e.guard != nil && !e.guard.AllowBodyBuffer(resp.ContentLength) {
		return
	}

	e.mu.Lock()
	rules := append([]RewriteRule(nil), e.rewrites...)
	e.mu.Unlock()

	var bodyRules []RewriteRule
	for _, r := range rules {
		if r.Action == RewriteBody && r.Pattern != nil && r.Pattern.MatchString(fullURL) && r.BodyFind != nil {
			bodyRules = append(bodyRules, r)
		}
	}
	if len(bodyRules) == 0 {
		return
	}

	limited := io.LimitReader(resp.Body, e.cfg.MaxBodyBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return
	}
	if int64(len(raw)) > e.cfg.MaxBodyBytes {
		// 超过单次限制时拼接流继续透传，避免丢数据
		resp.Body = io.NopCloser(io.MultiReader(bytes.NewReader(raw), resp.Body))
		return
	}
	resp.Body.Close()

	modified := raw
	for _, r := range bodyRules {
		modified = r.BodyFind.ReplaceAll(modified, []byte(r.BodyReplace))
	}
	resp.Body = io.NopCloser(bytes.NewReader(modified))
	resp.ContentLength = int64(len(modified))
	resp.Header.Set("Content-Length", fmt.Sprintf("%d", len(modified)))
	resp.Header.Del("Content-Encoding")
}

type prefixConn struct {
	net.Conn
	r io.Reader
}

func (c *prefixConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// PeekClientHelloSNI 无损读取首包提取 TLS SNI，并返回带回放缓冲的连接
func PeekClientHelloSNI(conn net.Conn) (string, net.Conn, bool) {
	hdr := make([]byte, 5)
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := io.ReadFull(conn, hdr)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil || n < 5 || hdr[0] != 0x16 { // 0x16 = TLS Handshake
		return "", &prefixConn{Conn: conn, r: io.MultiReader(bytes.NewReader(hdr[:n]), conn)}, false
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen <= 0 || recLen > 16384 {
		return "", &prefixConn{Conn: conn, r: io.MultiReader(bytes.NewReader(hdr), conn)}, false
	}
	payload := make([]byte, recLen)
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	pn, err := io.ReadFull(conn, payload)
	_ = conn.SetReadDeadline(time.Time{})
	replay := io.MultiReader(bytes.NewReader(hdr), bytes.NewReader(payload[:pn]), conn)
	wrapped := &prefixConn{Conn: conn, r: replay}
	if err != nil {
		return "", wrapped, false
	}
	sni := parseSNI(payload)
	return sni, wrapped, sni != ""
}

func parseSNI(data []byte) string {
	// HandshakeType(1)=ClientHello(1), Length(3), Version(2), Random(32)
	if len(data) < 38 || data[0] != 0x01 {
		return ""
	}
	pos := 38
	if pos >= len(data) {
		return ""
	}
	sidLen := int(data[pos])
	pos += 1 + sidLen
	if pos+2 > len(data) {
		return ""
	}
	csLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2 + csLen
	if pos >= len(data) {
		return ""
	}
	compLen := int(data[pos])
	pos += 1 + compLen
	if pos+2 > len(data) {
		return ""
	}
	extTotal := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2
	end := pos + extTotal
	if end > len(data) {
		end = len(data)
	}
	for pos+4 <= end {
		extType := binary.BigEndian.Uint16(data[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(data[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > end {
			break
		}
		if extType == 0x0000 && extLen > 5 { // server_name extension
			nameLen := int(binary.BigEndian.Uint16(data[pos+3 : pos+5]))
			if pos+5+nameLen <= pos+extLen {
				return string(data[pos+5 : pos+5+nameLen])
			}
		}
		pos += extLen
	}
	return ""
}

func pipeBidirectional(a, b net.Conn) error {
	errc := make(chan error, 2)
	go func() {
		_, err := io.Copy(b, a)
		errc <- err
	}()
	go func() {
		_, err := io.Copy(a, b)
		errc <- err
	}()
	return <-errc
}
