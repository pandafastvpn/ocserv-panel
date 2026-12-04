package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

type fakeACME struct {
	t               *testing.T
	base            string
	domain          string
	webroot         string
	pub             *ecdsa.PublicKey
	challengeDone   bool
	finalized       bool
	certPEM         []byte
	expectedKeyAuth string
	caKey           *rsa.PrivateKey
}

func (f *fakeACME) handle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Replay-Nonce", "nonce-"+fmt.Sprintf("%d", time.Now().UnixNano()))
	switch r.URL.Path {
	case "/directory":
		json.NewEncoder(w).Encode(map[string]string{
			"newNonce":   f.base + "/new-nonce",
			"newAccount": f.base + "/acct",
			"newOrder":   f.base + "/order",
		})
		return
	case "/new-nonce":
		w.WriteHeader(http.StatusOK)
		return
	}

	payload, ok := f.verifyJWS(r)
	if !ok {
		http.Error(w, "bad JWS", http.StatusBadRequest)
		return
	}
	switch r.URL.Path {
	case "/acct":
		w.Header().Set("Location", f.base+"/acct/1")
		json.NewEncoder(w).Encode(map[string]string{"status": "valid"})
	case "/order":
		var req struct {
			Identifiers []struct{ Value string } `json:"identifiers"`
		}
		if err := json.Unmarshal(payload, &req); err != nil || len(req.Identifiers) != 1 || req.Identifiers[0].Value != f.domain {
			f.t.Errorf("unexpected newOrder payload: %s", payload)
		}
		w.Header().Set("Location", f.base+"/order/1")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"status":         "pending",
			"authorizations": []string{f.base + "/authz/1"},
			"finalize":       f.base + "/finalize/1",
		})
	case "/authz/1":
		status := "pending"
		if f.challengeDone {
			status = "valid"
		}
		json.NewEncoder(w).Encode(map[string]interface{}{
			"status":     status,
			"identifier": map[string]string{"type": "dns", "value": f.domain},
			"challenges": []map[string]interface{}{{
				"type": "http-01", "url": f.base + "/chall/1", "token": "testtoken", "status": "pending",
			}},
		})
	case "/chall/1":
		if string(payload) != "{}" {
			f.t.Errorf("challenge response payload = %q, want {}", payload)
		}
		keyAuthPath := filepath.Join(f.webroot, ".well-known", "acme-challenge", "testtoken")
		data, err := os.ReadFile(keyAuthPath)
		if err != nil {
			f.t.Errorf("HTTP-01 challenge file missing: %v", err)
		} else if string(data) != f.expectedKeyAuth {
			f.t.Errorf("HTTP-01 keyAuth = %q, want %q", data, f.expectedKeyAuth)
		}
		f.challengeDone = true
		json.NewEncoder(w).Encode(map[string]string{"status": "processing"})
	case "/order/1":
		status := "processing"
		if f.finalized {
			status = "valid"
		}
		json.NewEncoder(w).Encode(map[string]interface{}{
			"status": status, "certificate": f.base + "/cert/1",
		})
	case "/finalize/1":
		var req struct{ CSR string }
		if err := json.Unmarshal(payload, &req); err != nil {
			f.t.Errorf("finalize payload: %v", err)
		}
		csrDER, err := base64.RawURLEncoding.DecodeString(req.CSR)
		if err != nil {
			f.t.Errorf("csr decode: %v", err)
		} else {
			csr, err := x509.ParseCertificateRequest(csrDER)
			if err != nil || len(csr.DNSNames) != 1 || csr.DNSNames[0] != f.domain {
				f.t.Errorf("unexpected CSR: %v %+v", err, csr)
			} else {
				tmpl := &x509.Certificate{
					SerialNumber:          big.NewInt(2),
					Subject:               csr.Subject,
					DNSNames:              csr.DNSNames,
					NotBefore:             time.Now().Add(-time.Hour),
					NotAfter:              time.Now().Add(90 * 24 * time.Hour),
					KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
					ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
					BasicConstraintsValid: true,
				}
				der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, csr.PublicKey, f.caKey)
				if err != nil {
					f.t.Fatalf("create cert: %v", err)
				}
				f.certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
			}
		}
		f.finalized = true
		json.NewEncoder(w).Encode(map[string]interface{}{
			"status": "processing", "certificate": f.base + "/cert/1",
		})
	case "/cert/1":
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		_, _ = w.Write(f.certPEM)
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeACME) verifyJWS(r *http.Request) ([]byte, bool) {
	var body struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		f.t.Errorf("decode JWS: %v", err)
		return nil, false
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(body.Protected)
	if err != nil {
		f.t.Errorf("decode protected: %v", err)
		return nil, false
	}
	var header struct {
		Alg   string `json:"alg"`
		Nonce string `json:"nonce"`
		URL   string `json:"url"`
		JWK   struct {
			X string `json:"x"`
			Y string `json:"y"`
		} `json:"jwk"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		f.t.Errorf("decode header: %v", err)
		return nil, false
	}
	if header.Alg != "ES256" || header.Nonce == "" || !strings.HasPrefix(header.URL, f.base) {
		f.t.Errorf("unexpected JWS header: %+v", header)
		return nil, false
	}
	pub := f.pub
	if header.JWK.X != "" {
		x, _ := base64.RawURLEncoding.DecodeString(header.JWK.X)
		y, _ := base64.RawURLEncoding.DecodeString(header.JWK.Y)
		pub = &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		f.pub = pub
		f.expectedKeyAuth = "testtoken." + thumbprintFromPublicKey(pub)
	}
	if pub == nil {
		f.t.Error("missing JWK in first request")
		return nil, false
	}
	sig, _ := base64.RawURLEncoding.DecodeString(body.Signature)
	digest := sha256.Sum256([]byte(body.Protected + "." + body.Payload))
	if !ecdsa.VerifyASN1(pub, digest[:], sig) {
		f.t.Error("invalid JWS signature")
		return nil, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(body.Payload)
	if err != nil {
		f.t.Errorf("decode payload: %v", err)
		return nil, false
	}
	return payload, true
}

func thumbprintFromPublicKey(pub *ecdsa.PublicKey) string {
	x, y := make([]byte, 32), make([]byte, 32)
	jwk := fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}`,
		base64.RawURLEncoding.EncodeToString(pub.X.FillBytes(x)),
		base64.RawURLEncoding.EncodeToString(pub.Y.FillBytes(y)))
	sum := sha256.Sum256([]byte(jwk))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func TestACMEIssuanceEndToEnd(t *testing.T) {
	tmp := t.TempDir()
	oldConfigPath, oldOverride, oldReload, oldConfig := configPath, acmeDirectoryOverride, reloadOcserv, config
	defer func() {
		configPath, acmeDirectoryOverride, reloadOcserv, config = oldConfigPath, oldOverride, oldReload, oldConfig
	}()
	configPath = filepath.Join(tmp, "data", "config.json")
	if err := os.MkdirAll(filepath.Dir(configPath), 0700); err != nil {
		t.Fatal(err)
	}
	certDir := filepath.Join(tmp, "certs")
	webroot := filepath.Join(tmp, "www")
	if err := os.MkdirAll(certDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(webroot, 0755); err != nil {
		t.Fatal(err)
	}
	domain := "vpn.example.com"
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeACME{t: t, domain: domain, webroot: webroot, caKey: caKey}
	srv := httptest.NewServer(http.HandlerFunc(fake.handle))
	defer srv.Close()
	fake.base = srv.URL
	acmeDirectoryOverride = srv.URL + "/directory"
	reloadOcserv = func() {}
	config = &AppConfig{
		CertDir:        certDir,
		AcmeDomain:     domain,
		AcmeEmail:      "admin@example.com",
		AcmeChallenge:  "webroot",
		AcmeWebroot:    webroot,
		AcmeRenewDays:  3,
		AcmeSkipDNSChk: true,
	}

	if err := issueManagedCert(true); err != nil {
		t.Fatalf("issueManagedCert: %v", err)
	}
	certPEM, err := os.ReadFile(filepath.Join(certDir, "server-cert.pem"))
	if err != nil {
		t.Fatalf("read cert: %v", err)
	}
	if string(certPEM) != string(fake.certPEM) {
		t.Fatal("server-cert.pem content mismatch")
	}
	keyInfo, err := os.Stat(filepath.Join(certDir, "server-key.pem"))
	if err != nil || keyInfo.Size() == 0 {
		t.Fatalf("server-key.pem missing or empty: %v", err)
	}
	if runtime.GOOS != "windows" {
		if mode := keyInfo.Mode().Perm(); mode != 0600 {
			t.Errorf("key permissions = %o, want 600", mode)
		}
	}
	days, err := certDaysRemaining(filepath.Join(certDir, "server-cert.pem"))
	if err != nil || days < 89 {
		t.Errorf("certDaysRemaining = %d, %v", days, err)
	}
	if !fake.challengeDone || !fake.finalized {
		t.Error("ACME challenge or finalize not exercised")
	}
	if _, err := os.Stat(filepath.Join(webroot, ".well-known", "acme-challenge", "testtoken")); !os.IsNotExist(err) {
		t.Error("challenge file not cleaned up")
	}
	status := getAcmeStatus()
	if status.LastError != "" || !strings.Contains(status.LastResult, domain) {
		t.Errorf("unexpected status: %+v", status)
	}
}

func TestNormalizeDomain(t *testing.T) {
	cases := map[string]string{
		" VPN.Example.COM. ": "vpn.example.com",
		"":                   "",
		"*.example.com":      "",
		"https://a.com":      "",
		"bad domain":         "",
	}
	for in, want := range cases {
		if got := normalizeDomain(in); got != want {
			t.Errorf("normalizeDomain(%q) = %q, want %q", in, got, want)
		}
	}
}
