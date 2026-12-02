package discovery

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/SilentHopx0/q-migrate/backend/internal/certificate"
	"github.com/SilentHopx0/q-migrate/backend/internal/config"
)

// TLSObservation contains handshake and certificate chain details.
type TLSObservation struct {
	Host                 string                           `json:"host"`
	Port                 int                              `json:"port"`
	SNI                  string                           `json:"sni"`
	TLSVersion           string                           `json:"tls_version"`
	CipherSuite          string                           `json:"cipher_suite"`
	KeyExchangeAlgorithm string                           `json:"key_exchange_algorithm"`
	KeyExchangeGroup     string                           `json:"key_exchange_group"`
	ALPNProtocol         string                           `json:"alpn_protocol"`
	ChainVerified        bool                             `json:"chain_verified"`
	VerificationError    string                           `json:"verification_error,omitempty"`
	Certificates         []*certificate.ParsedCertificate `json:"certificates"`
}

// TLSInspector handles authorized single-target TLS handshake probes.
type TLSInspector struct {
	config *config.Config
}

// NewTLSInspector creates a new TLSInspector.
func NewTLSInspector(cfg *config.Config) *TLSInspector {
	return &TLSInspector{config: cfg}
}

// InspectEndpoint probes the target endpoint with a single, bounded TLS handshake.
func (i *TLSInspector) InspectEndpoint(ctx context.Context, host string, port int, sni string, verifyChain bool) (*TLSObservation, error) {
	if err := i.validateTarget(host); err != nil {
		return nil, err
	}

	if port <= 0 || port > 65535 {
		port = 443
	}

	targetAddr := net.JoinHostPort(host, strconv.Itoa(port))
	serverName := sni
	if serverName == "" {
		serverName = host
	}

	timeout := time.Duration(i.config.TLSProbeTimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 8 * time.Second
	}

	dialer := &net.Dialer{Timeout: timeout}

	// We probe with InsecureSkipVerify: true so we can inspect self-signed lab certificates
	// without connection failure, then perform manual verification if requested.
	tlsConfig := &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true,
	}

	conn, err := tls.DialWithDialer(dialer, "tcp", targetAddr, tlsConfig)
	if err != nil {
		return nil, fmt.Errorf("TLS handshake failed to %s: %w", targetAddr, err)
	}
	defer conn.Close()

	state := conn.ConnectionState()

	// Extract TLS Version name
	tlsVersion := tlsVersionName(state.Version)

	// Extract Cipher Suite name
	cipherSuite := tls.CipherSuiteName(state.CipherSuite)
	if cipherSuite == "" {
		cipherSuite = fmt.Sprintf("0x%04X", state.CipherSuite)
	}

	// Extract Key Exchange algorithm and group
	kexAlgo, kexGroup := extractKeyExchange(state)

	// Parse certificate chain
	var parsedCerts []*certificate.ParsedCertificate
	for idx, cert := range state.PeerCertificates {
		parsedCerts = append(parsedCerts, certificate.FromX509(cert, idx))
	}

	// Test chain verification against system roots if requested
	chainVerified := false
	verificationError := ""
	if len(state.PeerCertificates) > 0 {
		leaf := state.PeerCertificates[0]
		intermediates := x509.NewCertPool()
		for _, ic := range state.PeerCertificates[1:] {
			intermediates.AddCert(ic)
		}

		verifyOpts := x509.VerifyOptions{
			DNSName:       serverName,
			Intermediates: intermediates,
		}

		if _, vErr := leaf.Verify(verifyOpts); vErr == nil {
			chainVerified = true
		} else {
			verificationError = vErr.Error()
		}
	}

	obs := &TLSObservation{
		Host:                 host,
		Port:                 port,
		SNI:                  serverName,
		TLSVersion:           tlsVersion,
		CipherSuite:          cipherSuite,
		KeyExchangeAlgorithm: kexAlgo,
		KeyExchangeGroup:     kexGroup,
		ALPNProtocol:         state.NegotiatedProtocol,
		ChainVerified:        chainVerified,
		VerificationError:    verificationError,
		Certificates:         parsedCerts,
	}

	return obs, nil
}

// validateTarget enforces SSRF and authorization guardrails.
func (i *TLSInspector) validateTarget(host string) error {
	host = strings.TrimSpace(host)
	if host == "" {
		return errors.New("host cannot be empty")
	}

	// Reject CIDR ranges, wildcards, and URL schemes
	if strings.ContainsAny(host, "/*?#%") {
		return fmt.Errorf("invalid host format '%s': wildcards and paths are not allowed", host)
	}

	// Check if IP or resolves to IP
	ips, err := net.LookupIP(host)
	if err == nil && len(ips) > 0 {
		for _, ip := range ips {
			// Unconditionally block link-local metadata addresses (e.g. 169.254.169.254)
			if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.String() == "169.254.169.254" {
				return fmt.Errorf("probes to link-local/cloud metadata IP %s are strictly forbidden", ip.String())
			}

			// Loopback check
			if ip.IsLoopback() && !i.config.AllowLocalhostLabProbes {
				return errors.New("probes to loopback addresses are disabled by policy")
			}

			// Private RFC 1918 networks check
			if ip.IsPrivate() && !ip.IsLoopback() && !i.config.AllowPrivateNetworkProbes {
				return fmt.Errorf("probes to private network IP %s are disabled by policy", ip.String())
			}
		}
	}

	return nil
}

func tlsVersionName(version uint16) string {
	switch version {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return fmt.Sprintf("Unknown (0x%04X)", version)
	}
}

func extractKeyExchange(state tls.ConnectionState) (algo string, group string) {
	// Go 1.24+ exposes CurveID directly on ConnectionState (including hybrid PQ KEMs like X25519MLKEM768)
	if state.CurveID != 0 {
		switch state.CurveID {
		case tls.X25519MLKEM768:
			return "Hybrid KEM", "X25519MLKEM768"
		case tls.SecP256r1MLKEM768:
			return "Hybrid KEM", "SecP256r1MLKEM768"
		case tls.SecP384r1MLKEM1024:
			return "Hybrid KEM", "SecP384r1MLKEM1024"
		case tls.MLKEM1024:
			return "PQC KEM", "ML-KEM-1024"
		case tls.X25519:
			return "ECDHE", "X25519"
		case tls.CurveP256:
			return "ECDHE", "P-256"
		case tls.CurveP384:
			return "ECDHE", "P-384"
		case tls.CurveP521:
			return "ECDHE", "P-521"
		default:
			if strings.Contains(strings.ToUpper(state.CurveID.String()), "MLKEM") {
				return "Hybrid KEM", state.CurveID.String()
			}
			return "ECDHE", state.CurveID.String()
		}
	}

	if state.Version == tls.VersionTLS13 {
		return "ECDHE / KEM", "X25519 (TLS 1.3 default)"
	}

	// In TLS 1.2 fallback when CurveID is 0, inspect negotiated cipher suite name
	suiteName := tls.CipherSuiteName(state.CipherSuite)
	if strings.Contains(suiteName, "ECDHE") {
		return "ECDHE", "P-256 / X25519"
	} else if strings.Contains(suiteName, "DHE") {
		return "DHE", "Finite Field DH"
	} else if strings.HasPrefix(suiteName, "TLS_RSA_") {
		return "RSA Key Transport (No Forward Secrecy)", "None (Static RSA)"
	}

	return "Classical KEX", "Unknown"
}
