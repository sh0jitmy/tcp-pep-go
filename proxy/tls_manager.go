// Copyright 2026 The tcp-pep-go Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package proxy

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	defaultAutoCertValidity    = 365 * 24 * time.Hour
	defaultAutoCertRenewBefore = 30 * 24 * time.Hour
	defaultReloadCheckInterval = 1 * time.Hour
	defaultAutoCertKeyBits     = 3072
	minAutoCertKeyBits         = 3072
	maxAutoCertKeyBits         = 8192
)

// TLSConfig configures zero-maintenance on-premise TLS certificate management.
type TLSConfig struct {
	// External certificate and private key files (optional).
	// If set, certificates are hot-reloaded on Reload() or file modification without restarting.
	CertFile string
	KeyFile  string

	// AutoSelfSigned enables automatic RSA (3072-bit or higher) self-signed certificate generation
	// and background renewal before expiry when CertFile/KeyFile are not provided.
	AutoSelfSigned bool
	// AutoDir is an optional directory to persist auto-generated cert/key (0600 permissions)
	// across daemon restarts so on-premise clients can pin the certificate fingerprint.
	AutoDir string
	// ExtraHosts adds extra DNS names or IP addresses to the auto-generated certificate SANs.
	ExtraHosts []string
	// KeyBits sets the RSA key size in bits for auto-generated certificates (default: 3072, min: 3072, max: 8192).
	KeyBits int
	// Validity controls auto-generated certificate lifetime (default: 365 days).
	Validity time.Duration
	// RenewBefore controls how early before expiry auto-generated certs renew (default: 30 days).
	RenewBefore time.Duration
}

// TLSManager manages TLS certificates with TLS 1.2+ enforcement, zero-downtime hot reload,
// and automatic on-premise self-signed certificate persistence and renewal.
type TLSManager struct {
	cfg TLSConfig

	mu          sync.RWMutex
	cert        *tls.Certificate
	leaf        *x509.Certificate
	fingerprint string
	certModTime time.Time
	keyModTime  time.Time

	stopCh   chan struct{}
	stopOnce sync.Once
}

// NewTLSManager initializes a TLSManager from cfg and loads or generates the initial certificate.
func NewTLSManager(cfg TLSConfig) (*TLSManager, error) {
	if cfg.KeyBits == 0 {
		cfg.KeyBits = defaultAutoCertKeyBits
	}
	if cfg.KeyBits < minAutoCertKeyBits || cfg.KeyBits > maxAutoCertKeyBits {
		return nil, fmt.Errorf("RSA key size must be between %d and %d bits (got %d)", minAutoCertKeyBits, maxAutoCertKeyBits, cfg.KeyBits)
	}
	if cfg.Validity <= 0 {
		cfg.Validity = defaultAutoCertValidity
	}
	if cfg.RenewBefore <= 0 || cfg.RenewBefore >= cfg.Validity {
		cfg.RenewBefore = defaultAutoCertRenewBefore
		if cfg.RenewBefore >= cfg.Validity {
			cfg.RenewBefore = cfg.Validity / 4
		}
	}

	m := &TLSManager{
		cfg:    cfg,
		stopCh: make(chan struct{}),
	}

	if cfg.CertFile != "" || cfg.KeyFile != "" {
		if cfg.CertFile == "" || cfg.KeyFile == "" {
			return nil, errors.New("both certFile and keyFile must be specified together")
		}
		if err := m.loadExternalCert(); err != nil {
			return nil, err
		}
		go m.watchLoop(defaultReloadCheckInterval)
		return m, nil
	}

	if !cfg.AutoSelfSigned {
		return nil, errors.New("TLSManager requires CertFile/KeyFile or AutoSelfSigned=true")
	}

	if err := m.loadOrGenerateAutoCert(); err != nil {
		return nil, err
	}
	go m.watchLoop(defaultReloadCheckInterval)
	return m, nil
}

// TLSServerConfig returns a hardened *tls.Config (TLS 1.2+, strong ciphers, dynamic GetCertificate).
func (m *TLSManager) TLSServerConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		},
		GetCertificate: m.GetCertificate,
	}
}

// GetCertificate implements tls.Config.GetCertificate for zero-downtime certificate rotation.
func (m *TLSManager) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.cert == nil {
		return nil, errors.New("no TLS certificate loaded")
	}
	return m.cert, nil
}

// FingerprintSHA256 returns the colon-separated SHA-256 fingerprint of the active leaf certificate.
func (m *TLSManager) FingerprintSHA256() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.fingerprint
}

// NotAfter returns the expiration time of the active leaf certificate.
func (m *TLSManager) NotAfter() time.Time {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.leaf == nil {
		return time.Time{}
	}
	return m.leaf.NotAfter
}

// Reload forces an immediate reload of external cert files or renews an expiring auto-managed cert.
func (m *TLSManager) Reload() error {
	if m.cfg.CertFile != "" && m.cfg.KeyFile != "" {
		return m.loadExternalCert()
	}
	return m.ensureAutoCertFresh()
}

// Close stops the background certificate watch/renewal goroutine.
func (m *TLSManager) Close() {
	m.stopOnce.Do(func() {
		close(m.stopCh)
	})
}

func (m *TLSManager) watchLoop(interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-m.stopCh:
			return
		case <-ticker.C:
			if m.cfg.CertFile != "" && m.cfg.KeyFile != "" {
				if err := m.reloadExternalIfChanged(); err != nil {
					log.Printf("[TLSManager] Hot-reload failed (keeping current cert): %v", err)
				}
			} else if m.cfg.AutoSelfSigned {
				if err := m.ensureAutoCertFresh(); err != nil {
					log.Printf("[TLSManager] Auto-cert renewal check failed: %v", err)
				}
			}
		}
	}
}

func (m *TLSManager) reloadExternalIfChanged() error {
	cInfo, err := os.Stat(m.cfg.CertFile)
	if err != nil {
		return err
	}
	kInfo, err := os.Stat(m.cfg.KeyFile)
	if err != nil {
		return err
	}

	m.mu.RLock()
	unchanged := cInfo.ModTime().Equal(m.certModTime) && kInfo.ModTime().Equal(m.keyModTime)
	m.mu.RUnlock()
	if unchanged {
		return nil
	}

	if err := m.loadExternalCert(); err != nil {
		return err
	}
	log.Printf("[TLSManager] Hot-reloaded TLS certificate from %s (SHA256=%s, expires=%s)",
		m.cfg.CertFile, m.FingerprintSHA256(), m.NotAfter().Format(time.RFC3339))
	return nil
}

func (m *TLSManager) loadExternalCert() error {
	cInfo, err := os.Stat(m.cfg.CertFile)
	if err != nil {
		return fmt.Errorf("stat cert file: %w", err)
	}
	kInfo, err := os.Stat(m.cfg.KeyFile)
	if err != nil {
		return fmt.Errorf("stat key file: %w", err)
	}

	pair, err := tls.LoadX509KeyPair(m.cfg.CertFile, m.cfg.KeyFile)
	if err != nil {
		return fmt.Errorf("load TLS key pair: %w", err)
	}
	leaf, fp, err := parseLeafAndFingerprint(&pair)
	if err != nil {
		return err
	}

	m.mu.Lock()
	m.cert = &pair
	m.leaf = leaf
	m.fingerprint = fp
	m.certModTime = cInfo.ModTime()
	m.keyModTime = kInfo.ModTime()
	m.mu.Unlock()
	return nil
}

func (m *TLSManager) autoCertPaths() (string, string) {
	if m.cfg.AutoDir == "" {
		return "", ""
	}
	return filepath.Join(m.cfg.AutoDir, "monitor.crt"), filepath.Join(m.cfg.AutoDir, "monitor.key")
}

func (m *TLSManager) loadOrGenerateAutoCert() error {
	certPath, keyPath := m.autoCertPaths()
	if certPath != "" && keyPath != "" {
		if pair, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
			if leaf, fp, parseErr := parseLeafAndFingerprint(&pair); parseErr == nil {
				rsaPub, isRSA := leaf.PublicKey.(*rsa.PublicKey)
				keyCompliant := isRSA && rsaPub.N.BitLen() >= m.cfg.KeyBits
				if keyCompliant && time.Until(leaf.NotAfter) > m.cfg.RenewBefore {
					m.mu.Lock()
					m.cert = &pair
					m.leaf = leaf
					m.fingerprint = fp
					m.mu.Unlock()
					log.Printf("[TLSManager] Loaded persisted self-managed RSA-%d TLS cert from %s (SHA256=%s, expires=%s)",
						rsaPub.N.BitLen(), certPath, fp, leaf.NotAfter.Format(time.RFC3339))
					return nil
				}
				if !keyCompliant {
					log.Printf("[TLSManager] Persisted TLS cert does not meet RSA >= %d-bit policy; regenerating automatically",
						m.cfg.KeyBits)
				} else {
					log.Printf("[TLSManager] Persisted TLS cert expires soon (%s); regenerating automatically",
						leaf.NotAfter.Format(time.RFC3339))
				}
			}
		}
	}
	return m.generateAndInstallAutoCert()
}

func (m *TLSManager) ensureAutoCertFresh() error {
	m.mu.RLock()
	leaf := m.leaf
	m.mu.RUnlock()

	if leaf != nil && time.Until(leaf.NotAfter) > m.cfg.RenewBefore {
		return nil
	}
	log.Printf("[TLSManager] Auto-managed TLS certificate approaching expiry; renewing with zero downtime")
	return m.generateAndInstallAutoCert()
}

func (m *TLSManager) generateAndInstallAutoCert() error {
	priv, err := rsa.GenerateKey(rand.Reader, m.cfg.KeyBits)
	if err != nil {
		return fmt.Errorf("generate RSA-%d key: %w", m.cfg.KeyBits, err)
	}

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return fmt.Errorf("generate certificate serial: %w", err)
	}

	now := time.Now()
	dnsNames, ipAddrs := collectCertSANs(m.cfg.ExtraHosts)

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"tcp-pep-go On-Premise Monitor"},
			CommonName:   "tcp-pep-go-monitor",
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(m.cfg.Validity),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           ipAddrs,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return fmt.Errorf("create self-signed certificate: %w", err)
	}

	keyBytes, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return fmt.Errorf("marshal RSA private key: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyBytes})

	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return fmt.Errorf("parse generated key pair: %w", err)
	}
	leaf, fp, err := parseLeafAndFingerprint(&pair)
	if err != nil {
		return err
	}

	certPath, keyPath := m.autoCertPaths()
	if certPath != "" && keyPath != "" {
		if err := os.MkdirAll(m.cfg.AutoDir, 0o700); err != nil {
			return fmt.Errorf("create auto TLS dir: %w", err)
		}
		if err := writeFileAtomic(certPath, certPEM, 0o600); err != nil {
			return fmt.Errorf("persist auto cert: %w", err)
		}
		if err := writeFileAtomic(keyPath, keyPEM, 0o600); err != nil {
			return fmt.Errorf("persist auto key: %w", err)
		}
	}

	m.mu.Lock()
	m.cert = &pair
	m.leaf = leaf
	m.fingerprint = fp
	m.mu.Unlock()

	log.Printf("[TLSManager] Generated self-managed RSA-%d TLS cert (SHA256=%s, expires=%s)",
		m.cfg.KeyBits, fp, leaf.NotAfter.Format(time.RFC3339))
	return nil
}

func parseLeafAndFingerprint(pair *tls.Certificate) (*x509.Certificate, string, error) {
	if len(pair.Certificate) == 0 {
		return nil, "", errors.New("empty certificate chain")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, "", fmt.Errorf("parse leaf certificate: %w", err)
	}
	pair.Leaf = leaf
	sum := sha256.Sum256(leaf.Raw)
	hexStr := strings.ToUpper(hex.EncodeToString(sum[:]))
	var b strings.Builder
	for i := 0; i < len(hexStr); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(hexStr[i : i+2])
	}
	return leaf, b.String(), nil
}

func collectCertSANs(extraHosts []string) ([]string, []net.IP) {
	dnsSet := map[string]struct{}{"localhost": {}}
	ipList := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	ipSeen := map[string]struct{}{"127.0.0.1": {}, "::1": {}}

	if host, err := os.Hostname(); err == nil && host != "" {
		dnsSet[host] = struct{}{}
	}

	if ifaces, err := net.InterfaceAddrs(); err == nil {
		for _, a := range ifaces {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil && !ipNet.IP.IsLinkLocalUnicast() {
				s := ipNet.IP.String()
				if _, exists := ipSeen[s]; !exists {
					ipSeen[s] = struct{}{}
					ipList = append(ipList, ipNet.IP)
				}
			}
		}
	}

	for _, h := range extraHosts {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if ip := net.ParseIP(h); ip != nil {
			s := ip.String()
			if _, exists := ipSeen[s]; !exists {
				ipSeen[s] = struct{}{}
				ipList = append(ipList, ip)
			}
		} else {
			dnsSet[h] = struct{}{}
		}
	}

	dnsNames := make([]string, 0, len(dnsSet))
	for d := range dnsSet {
		dnsNames = append(dnsNames, d)
	}
	return dnsNames, ipList
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// IsLoopbackListenAddr reports whether addr explicitly binds exclusively to a loopback interface.
func IsLoopbackListenAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "" {
		return false // ":8080" binds to all interfaces (0.0.0.0 / ::)
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
