package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	acmeProdURL       = "https://acme-v02.api.letsencrypt.org/directory"
	acmeStagingURL    = "https://acme-staging-v02.api.letsencrypt.org/directory"
	acmeAccountFile   = "acme-account.key"
	defaultRenewDays  = 30
	acmeChallengePath = "/.well-known/acme-challenge/"
)

type acmeDirectory struct {
	NewNonceURL   string `json:"newNonce"`
	NewAccountURL string `json:"newAccount"`
	NewOrderURL   string `json:"newOrder"`
}

type acmeProblem struct {
	Type   string `json:"type"`
	Detail string `json:"detail"`
}

func (p *acmeProblem) Error() string {
	if p == nil {
		return ""
	}
	if p.Detail != "" {
		return p.Detail
	}
	return p.Type
}

type acmeAuthz struct {
	Status     string                 `json:"status"`
	Identifier struct{ Value string } `json:"identifier"`
	Challenges []acmeChallenge        `json:"challenges"`
	Error      *acmeProblem           `json:"error"`
}

type acmeChallenge struct {
	Type   string       `json:"type"`
	URL    string       `json:"url"`
	Token  string       `json:"token"`
	Status string       `json:"status"`
	Error  *acmeProblem `json:"error"`
}

type acmeOrder struct {
	Status         string       `json:"status"`
	Finalize       string       `json:"finalize"`
	Certificate    string       `json:"certificate"`
	Authorizations []string     `json:"authorizations"`
	Error          *acmeProblem `json:"error"`
}

// acmeStatus is kept in memory; the durable settings live in config.json.
type acmeStatus struct {
	Running     bool   `json:"running"`
	LastRun     string `json:"last_run"`
	LastResult  string `json:"last_result"`
	LastError   string `json:"last_error"`
	DNSInfo     string `json:"dns_info"`
	RenewDays   int    `json:"renew_days"`
	AutoEnabled bool   `json:"auto_enabled"`
}

var (
	acmeStateMu sync.RWMutex
	acmeState   = acmeStatus{}

	acmeRunMu sync.Mutex
)

func getAcmeStatus() acmeStatus {
	acmeStateMu.RLock()
	defer acmeStateMu.RUnlock()
	return acmeState
}

func updateAcmeStatus(fn func(*acmeStatus)) {
	acmeStateMu.Lock()
	defer acmeStateMu.Unlock()
	fn(&acmeState)
}

// ============================================================
// ACME JWS client
// ============================================================

type acmeClient struct {
	dir        acmeDirectory
	baseURL    string
	accountKey *ecdsa.PrivateKey
	kid        string
	nonce      string
	httpClient *http.Client
}

func newAcmeClient(directoryURL string, accountKey *ecdsa.PrivateKey) (*acmeClient, error) {
	client := &acmeClient{
		baseURL:    directoryURL,
		accountKey: accountKey,
		httpClient: &http.Client{Timeout: 20 * time.Second},
	}
	resp, err := client.httpClient.Get(directoryURL)
	if err != nil {
		return nil, fmt.Errorf("获取 ACME 目录失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("ACME 目录返回 HTTP %d", resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(&client.dir); err != nil {
		return nil, fmt.Errorf("解析 ACME 目录失败: %w", err)
	}
	if client.dir.NewNonceURL == "" || client.dir.NewAccountURL == "" || client.dir.NewOrderURL == "" {
		return nil, fmt.Errorf("ACME 目录缺少必要字段")
	}
	if n := resp.Header.Get("Replay-Nonce"); n != "" {
		client.nonce = n
	}
	return client, nil
}

func (c *acmeClient) jwk() map[string]string {
	// RFC 7638 requires fixed-width EC coordinates for the JWK thumbprint.
	x := make([]byte, 32)
	y := make([]byte, 32)
	return map[string]string{
		"kty": "EC",
		"crv": "P-256",
		"x":   base64.RawURLEncoding.EncodeToString(c.accountKey.X.FillBytes(x)),
		"y":   base64.RawURLEncoding.EncodeToString(c.accountKey.Y.FillBytes(y)),
	}
}

func (c *acmeClient) thumbprint() string {
	jwk := c.jwk()
	canonical := fmt.Sprintf(`{"crv":%q,"kty":%q,"x":%q,"y":%q}`, jwk["crv"], jwk["kty"], jwk["x"], jwk["y"])
	sum := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (c *acmeClient) resolve(ref string) string {
	if ref == "" {
		return ""
	}
	if u, err := url.Parse(ref); err == nil && u.IsAbs() {
		return ref
	}
	base, err := url.Parse(c.baseURL)
	if err != nil {
		return ref
	}
	u, err := url.Parse(ref)
	if err != nil {
		return ref
	}
	u.Scheme = base.Scheme
	u.Host = base.Host
	return u.String()
}

func (c *acmeClient) refreshNonce() error {
	req, _ := http.NewRequest(http.MethodHead, c.dir.NewNonceURL, nil)
	resp, err := c.httpClient.Do(req)
	if err == nil {
		defer resp.Body.Close()
		if n := resp.Header.Get("Replay-Nonce"); n != "" {
			c.nonce = n
			return nil
		}
	}
	resp, err = c.httpClient.Get(c.dir.NewNonceURL)
	if err != nil {
		return fmt.Errorf("获取 ACME nonce 失败: %w", err)
	}
	defer resp.Body.Close()
	if n := resp.Header.Get("Replay-Nonce"); n != "" {
		c.nonce = n
		return nil
	}
	resp, err = c.httpClient.Get(c.baseURL)
	if err == nil {
		defer resp.Body.Close()
		if n := resp.Header.Get("Replay-Nonce"); n != "" {
			c.nonce = n
			return nil
		}
	}
	return fmt.Errorf("ACME 服务器未提供 Replay-Nonce")
}

// post sends a signed JWS request. payload == nil means POST-as-GET (empty payload).
// If out is *[]byte the raw response body is returned (used for certificate download).
func (c *acmeClient) post(requestURL string, payload []byte, out interface{}) (http.Header, error) {
	for attempt := 0; attempt < 3; attempt++ {
		if c.nonce == "" {
			if err := c.refreshNonce(); err != nil {
				return nil, err
			}
		}
		protected := map[string]interface{}{
			"alg":   "ES256",
			"nonce": c.nonce,
			"url":   requestURL,
		}
		if c.kid != "" {
			protected["kid"] = c.kid
		} else {
			protected["jwk"] = c.jwk()
		}
		headerJSON, err := json.Marshal(protected)
		if err != nil {
			return nil, err
		}
		encodedPayload := base64.RawURLEncoding.EncodeToString(payload)
		signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." + encodedPayload
		digest := sha256.Sum256([]byte(signingInput))
		sig, err := ecdsa.SignASN1(rand.Reader, c.accountKey, digest[:])
		if err != nil {
			return nil, err
		}
		body, err := json.Marshal(map[string]string{
			"protected": base64.RawURLEncoding.EncodeToString(headerJSON),
			"payload":   encodedPayload,
			"signature": base64.RawURLEncoding.EncodeToString(sig),
		})
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequest(http.MethodPost, requestURL, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/jose+json")
		resp, err := c.httpClient.Do(req)
		if err != nil {
			return nil, err
		}
		if n := resp.Header.Get("Replay-Nonce"); n != "" {
			c.nonce = n
		}
		raw, readErr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if readErr != nil {
			return nil, readErr
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			if out != nil {
				if b, ok := out.(*[]byte); ok {
					*b = raw
				} else if len(raw) > 0 {
					if err := json.Unmarshal(raw, out); err != nil {
						return nil, fmt.Errorf("解析 ACME 响应失败: %w", err)
					}
				}
			}
			return resp.Header, nil
		}
		var problem acmeProblem
		_ = json.Unmarshal(raw, &problem)
		if strings.Contains(problem.Type, "badNonce") && attempt < 2 {
			c.nonce = ""
			continue
		}
		if problem.Type != "" {
			return nil, &problem
		}
		return nil, fmt.Errorf("ACME 请求失败: HTTP %d: %s", resp.StatusCode, string(raw))
	}
	return nil, fmt.Errorf("ACME 请求重试次数耗尽")
}

func (c *acmeClient) registerAccount(email string) error {
	contacts := []string{}
	if strings.TrimSpace(email) != "" {
		contacts = append(contacts, "mailto:"+strings.TrimSpace(email))
	}
	payload, _ := json.Marshal(map[string]interface{}{
		"termsOfServiceAgreed": true,
		"contacts":             contacts,
	})
	header, err := c.post(c.dir.NewAccountURL, payload, nil)
	if err != nil {
		return fmt.Errorf("注册 ACME 账户失败: %w", err)
	}
	kid := header.Get("Location")
	if kid == "" {
		return fmt.Errorf("ACME 账户响应缺少 Location 头")
	}
	c.kid = kid
	return nil
}

func (c *acmeClient) newOrder(domain string) (acmeOrder, string, error) {
	payload, _ := json.Marshal(map[string]interface{}{
		"identifiers": []map[string]string{{"type": "dns", "value": domain}},
	})
	var order acmeOrder
	header, err := c.post(c.dir.NewOrderURL, payload, &order)
	if err != nil {
		return order, "", fmt.Errorf("创建 ACME 订单失败: %w", err)
	}
	return order, header.Get("Location"), nil
}

func (c *acmeClient) getAuthz(authzURL string) (acmeAuthz, error) {
	var authz acmeAuthz
	_, err := c.post(c.resolve(authzURL), nil, &authz)
	return authz, err
}

func (c *acmeClient) waitAuthz(authzURL string, timeout time.Duration) (acmeAuthz, error) {
	deadline := time.Now().Add(timeout)
	for {
		authz, err := c.getAuthz(authzURL)
		if err != nil {
			return authz, err
		}
		if authz.Status == "valid" {
			return authz, nil
		}
		if authz.Status == "invalid" || authz.Error != nil {
			if authz.Error != nil {
				return authz, authz.Error
			}
			return authz, fmt.Errorf("域名验证被拒绝")
		}
		if time.Now().After(deadline) {
			return authz, fmt.Errorf("等待域名验证超时（%s）", authz.Status)
		}
		time.Sleep(2 * time.Second)
	}
}

func (c *acmeClient) finalize(finalizeURL, orderURL string, csrDER []byte) (acmeOrder, error) {
	payload, _ := json.Marshal(map[string]string{"csr": base64.RawURLEncoding.EncodeToString(csrDER)})
	var order acmeOrder
	_, err := c.post(c.resolve(finalizeURL), payload, &order)
	if err != nil && order.Error != nil {
		return order, order.Error
	}
	if err != nil {
		return order, err
	}
	deadline := time.Now().Add(2 * time.Minute)
	for order.Status != "valid" {
		if order.Status == "invalid" || order.Error != nil {
			if order.Error != nil {
				return order, order.Error
			}
			return order, fmt.Errorf("订单状态异常: %s", order.Status)
		}
		if time.Now().After(deadline) {
			return order, fmt.Errorf("等待证书签发超时（%s）", order.Status)
		}
		time.Sleep(2 * time.Second)
		if _, err := c.post(c.resolve(orderURL), nil, &order); err != nil {
			return order, err
		}
	}
	return order, nil
}

// ============================================================
// HTTP-01 challenge providers
// ============================================================

type challengeProvider interface {
	start(token, keyAuth string) error
	stop()
}

type standaloneProvider struct {
	server  *http.Server
	token   string
	keyAuth string
}

func (p *standaloneProvider) start(token, keyAuth string) error {
	listener, err := net.Listen("tcp", ":80")
	if err != nil {
		return fmt.Errorf("无法监听 80 端口（standalone 模式要求 80 端口空闲且公网可达）: %w", err)
	}
	p.token, p.keyAuth = token, keyAuth
	mux := http.NewServeMux()
	mux.HandleFunc(acmeChallengePath, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == acmeChallengePath+p.token {
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = io.WriteString(w, p.keyAuth)
			return
		}
		http.NotFound(w, r)
	})
	p.server = &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = p.server.Serve(listener) }()
	return nil
}

func (p *standaloneProvider) stop() {
	if p.server == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = p.server.Shutdown(ctx)
}

type webrootProvider struct {
	root string
	path string
}

func (p *webrootProvider) start(token, keyAuth string) error {
	dir := filepath.Join(p.root, ".well-known", "acme-challenge")
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("创建 webroot 验证目录失败: %w", err)
	}
	p.path = filepath.Join(dir, token)
	return os.WriteFile(p.path, []byte(keyAuth), 0644)
}

func (p *webrootProvider) stop() {
	if p.path != "" {
		_ = os.Remove(p.path)
	}
}

// ============================================================
// Domain and certificate helpers
// ============================================================

func normalizeDomain(domain string) string {
	d := strings.ToLower(strings.TrimSpace(domain))
	d = strings.TrimSuffix(d, ".")
	if d == "" {
		return ""
	}
	if strings.ContainsAny(d, "*/:@") || strings.Contains(d, " ") {
		return ""
	}
	return d
}

func validateDomainResolution(domain string, skip bool) (string, error) {
	if skip {
		return "已跳过解析校验", nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, domain)
	if err != nil || len(ips) == 0 {
		return "", fmt.Errorf("域名 %s 没有可用的 A/AAAA 解析记录", domain)
	}
	local := map[string]bool{}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, addr := range addrs {
			if ipNet, ok := addr.(*net.IPNet); ok {
				local[ipNet.IP.String()] = true
			}
		}
	}
	publicIP := ""
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Get("https://api.ipify.org")
	if err == nil {
		defer resp.Body.Close()
		if resp.StatusCode == 200 {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 128))
			publicIP = strings.TrimSpace(string(b))
		}
	}
	var details []string
	matched := false
	for _, ip := range ips {
		details = append(details, ip.String())
		if local[ip.String()] || (publicIP != "" && ip.String() == publicIP) {
			matched = true
		}
	}
	info := fmt.Sprintf("域名解析: %s；本机公网 IP: %s", strings.Join(details, ", "), publicIP)
	if !matched {
		return info, fmt.Errorf("%s（解析结果与本机不一致，HTTP-01 验证会失败）", info)
	}
	return info, nil
}

func certDaysRemaining(certPath string) (int, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return 0, err
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return 0, fmt.Errorf("证书不是有效的 PEM 格式")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return 0, err
	}
	return int(time.Until(cert.NotAfter).Hours() / 24), nil
}

func loadAcmeAccountKey() (*ecdsa.PrivateKey, error) {
	path := filepath.Join(filepath.Dir(configPath), acmeAccountFile)
	if data, err := os.ReadFile(path); err == nil {
		block, _ := pem.Decode(data)
		if block != nil {
			if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
				return key, nil
			}
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0600); err != nil {
		return nil, fmt.Errorf("保存 ACME 账户密钥失败: %w", err)
	}
	return key, nil
}

func writeManagedCert(cfg *AppConfig, domain string, certPEM []byte, keyPEM []byte) error {
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return fmt.Errorf("证书与私钥不匹配: %w", err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return fmt.Errorf("签发的证书不是 PEM 格式")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	if err := cert.VerifyHostname(domain); err != nil {
		return fmt.Errorf("证书域名校验失败: %w", err)
	}
	if !bytes.HasSuffix(certPEM, []byte("\n")) {
		certPEM = append(certPEM, '\n')
	}
	certPath := filepath.Join(cfg.CertDir, "server-cert.pem")
	keyPath := filepath.Join(cfg.CertDir, "server-key.pem")
	certTmp, err := os.CreateTemp(cfg.CertDir, "server-cert-*.tmp")
	if err != nil {
		return err
	}
	keyTmp, err := os.CreateTemp(cfg.CertDir, "server-key-*.tmp")
	if err != nil {
		certTmp.Close()
		os.Remove(certTmp.Name())
		return err
	}
	ok := false
	defer func() {
		certTmp.Close()
		keyTmp.Close()
		if !ok {
			os.Remove(certTmp.Name())
			os.Remove(keyTmp.Name())
		}
	}()
	if _, err := certTmp.Write(certPEM); err != nil {
		return err
	}
	if _, err := keyTmp.Write(keyPEM); err != nil {
		return err
	}
	if err := certTmp.Chmod(0644); err != nil {
		return err
	}
	if err := keyTmp.Chmod(0600); err != nil {
		return err
	}
	if err := certTmp.Close(); err != nil {
		return err
	}
	if err := keyTmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(certTmp.Name(), certPath); err != nil {
		return fmt.Errorf("写入 server-cert.pem 失败: %w", err)
	}
	if err := os.Rename(keyTmp.Name(), keyPath); err != nil {
		return fmt.Errorf("写入 server-key.pem 失败: %w", err)
	}
	ok = true
	reloadOcserv()
	return nil
}

// ============================================================
// Issuance / renewal
// ============================================================

var acmeDirectoryOverride = ""

func acmeDirectoryURL(staging bool) string {
	if acmeDirectoryOverride != "" {
		return acmeDirectoryOverride
	}
	if staging {
		return acmeStagingURL
	}
	return acmeProdURL
}

func acmeRenewDays(cfg *AppConfig) int {
	if cfg.AcmeRenewDays <= 0 || cfg.AcmeRenewDays > 365 {
		return defaultRenewDays
	}
	return cfg.AcmeRenewDays
}

// issueManagedCert issues (or renews) the certificate. When force is false it
// is a no-op if the current certificate is still valid longer than the threshold.
func issueManagedCert(force bool) error {
	acmeRunMu.Lock()
	defer acmeRunMu.Unlock()

	cfg := getConfig()
	domain := normalizeDomain(cfg.AcmeDomain)
	if domain == "" {
		return fmt.Errorf("请先配置有效域名")
	}
	renewDays := acmeRenewDays(cfg)
	updateAcmeStatus(func(s *acmeStatus) {
		s.Running = true
		s.LastRun = time.Now().Format("2006-01-02 15:04:05")
		s.LastError = ""
		s.RenewDays = renewDays
		s.AutoEnabled = cfg.AcmeEnabled
	})
	defer updateAcmeStatus(func(s *acmeStatus) { s.Running = false })

	certPath := filepath.Join(cfg.CertDir, "server-cert.pem")
	if !force {
		if days, err := certDaysRemaining(certPath); err == nil && days > renewDays {
			return nil
		}
	}
	if strings.Contains(domain, "*") {
		return fmt.Errorf("不支持通配符域名（HTTP-01 只能验证具体域名）")
	}

	dnsInfo, err := validateDomainResolution(domain, cfg.AcmeSkipDNSChk)
	updateAcmeStatus(func(s *acmeStatus) { s.DNSInfo = dnsInfo })
	if err != nil {
		updateAcmeStatus(func(s *acmeStatus) { s.LastError = err.Error() })
		return err
	}

	accountKey, err := loadAcmeAccountKey()
	if err != nil {
		updateAcmeStatus(func(s *acmeStatus) { s.LastError = err.Error() })
		return err
	}
	client, err := newAcmeClient(acmeDirectoryURL(cfg.AcmeStaging), accountKey)
	if err != nil {
		updateAcmeStatus(func(s *acmeStatus) { s.LastError = err.Error() })
		return err
	}
	if err := client.registerAccount(cfg.AcmeEmail); err != nil {
		updateAcmeStatus(func(s *acmeStatus) { s.LastError = err.Error() })
		return err
	}
	order, orderURL, err := client.newOrder(domain)
	if err != nil {
		updateAcmeStatus(func(s *acmeStatus) { s.LastError = err.Error() })
		return err
	}

	mode := cfg.AcmeChallenge
	if mode == "" {
		mode = "standalone"
	}
	for _, authzURL := range order.Authorizations {
		authz, err := client.getAuthz(authzURL)
		if err != nil {
			updateAcmeStatus(func(s *acmeStatus) { s.LastError = err.Error() })
			return err
		}
		var selected *acmeChallenge
		for i := range authz.Challenges {
			if authz.Challenges[i].Type == "http-01" {
				selected = &authz.Challenges[i]
				break
			}
		}
		if selected == nil {
			err := fmt.Errorf("ACME 服务器未提供 http-01 验证方式")
			updateAcmeStatus(func(s *acmeStatus) { s.LastError = err.Error() })
			return err
		}
		var provider challengeProvider
		switch mode {
		case "webroot":
			if strings.TrimSpace(cfg.AcmeWebroot) == "" {
				err := fmt.Errorf("webroot 模式需要填写网站根目录")
				updateAcmeStatus(func(s *acmeStatus) { s.LastError = err.Error() })
				return err
			}
			provider = &webrootProvider{root: cfg.AcmeWebroot}
		default:
			provider = &standaloneProvider{}
		}
		keyAuth := selected.Token + "." + client.thumbprint()
		if err := provider.start(selected.Token, keyAuth); err != nil {
			updateAcmeStatus(func(s *acmeStatus) { s.LastError = err.Error() })
			return err
		}
		_, respondErr := client.post(client.resolve(selected.URL), []byte("{}"), nil)
		waitResult, waitErr := client.waitAuthz(authzURL, 2*time.Minute)
		provider.stop()
		if respondErr != nil {
			updateAcmeStatus(func(s *acmeStatus) { s.LastError = respondErr.Error() })
			return respondErr
		}
		if waitErr != nil {
			updateAcmeStatus(func(s *acmeStatus) { s.LastError = waitErr.Error() })
			return waitErr
		}
		_ = waitResult
	}

	certKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		updateAcmeStatus(func(s *acmeStatus) { s.LastError = err.Error() })
		return err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkixName(domain),
		DNSNames: []string{domain},
	}, certKey)
	if err != nil {
		updateAcmeStatus(func(s *acmeStatus) { s.LastError = err.Error() })
		return err
	}
	finalized, err := client.finalize(order.Finalize, orderURL, csrDER)
	if err != nil {
		updateAcmeStatus(func(s *acmeStatus) { s.LastError = err.Error() })
		return err
	}
	var certPEM []byte
	if _, err := client.post(client.resolve(finalized.Certificate), nil, &certPEM); err != nil {
		updateAcmeStatus(func(s *acmeStatus) { s.LastError = err.Error() })
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(certKey),
	})
	if err := writeManagedCert(cfg, domain, certPEM, keyPEM); err != nil {
		updateAcmeStatus(func(s *acmeStatus) { s.LastError = err.Error() })
		return err
	}
	msg := fmt.Sprintf("已为 %s 签发证书，有效期至 %s", domain, certNotAfter(certPEM))
	updateAcmeStatus(func(s *acmeStatus) {
		s.LastResult = msg
		s.LastError = ""
	})
	log.Printf("ACME: %s", msg)
	return nil
}

func pkixName(domain string) pkix.Name {
	return pkix.Name{CommonName: domain}
}

func certNotAfter(certPEM []byte) string {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return "未知"
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "未知"
	}
	return cert.NotAfter.Format("2006-01-02")
}

func startAcmeRenewer() {
	for {
		time.Sleep(6 * time.Hour)
		cfg := getConfig()
		if !cfg.AcmeEnabled || normalizeDomain(cfg.AcmeDomain) == "" {
			continue
		}
		if err := issueManagedCert(false); err != nil {
			log.Printf("ACME 自动续期失败: %v", err)
		}
	}
}

// ============================================================
// HTTP handlers
// ============================================================

func handleCertACME(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/certs", http.StatusSeeOther)
		return
	}
	_ = r.ParseForm()
	cfg := getConfig()
	switch r.FormValue("action") {
	case "save":
		cfg.AcmeEnabled = r.FormValue("enabled") == "1"
		cfg.AcmeDomain = normalizeDomain(r.FormValue("domain"))
		cfg.AcmeEmail = strings.TrimSpace(r.FormValue("email"))
		cfg.AcmeChallenge = r.FormValue("challenge")
		if cfg.AcmeChallenge != "webroot" {
			cfg.AcmeChallenge = "standalone"
		}
		cfg.AcmeWebroot = strings.TrimSpace(r.FormValue("webroot"))
		days, _ := strconv.Atoi(r.FormValue("renew_days"))
		cfg.AcmeRenewDays = days
		cfg.AcmeStaging = r.FormValue("staging") == "1"
		cfg.AcmeSkipDNSChk = r.FormValue("skip_dns_check") == "1"
		if cfg.AcmeEnabled && cfg.AcmeDomain == "" {
			http.Redirect(w, r, "/certs?acme_msg="+url.QueryEscape("自动续期已开启，但域名为空"), http.StatusSeeOther)
			return
		}
		setConfig(cfg)
		updateAcmeStatus(func(s *acmeStatus) {
			s.AutoEnabled = cfg.AcmeEnabled
			s.RenewDays = acmeRenewDays(cfg)
		})
		http.Redirect(w, r, "/certs?acme_msg="+url.QueryEscape("ACME 设置已保存"), http.StatusSeeOther)
	case "issue":
		if err := issueManagedCert(true); err != nil {
			http.Redirect(w, r, "/certs?acme_msg="+url.QueryEscape("申请失败: "+err.Error()), http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/certs?acme_msg="+url.QueryEscape("证书申请成功并已应用到 ocserv"), http.StatusSeeOther)
	default:
		http.Redirect(w, r, "/certs", http.StatusSeeOther)
	}
}

func handleCertACMEStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(getAcmeStatus())
}
