package discovery

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/SilentHopx0/q-migrate/backend/internal/certificate"
	"github.com/SilentHopx0/q-migrate/backend/internal/config"
)

// ValidationError marks malformed target host/port input.
type ValidationError struct {
	Message string
}

func (e *ValidationError) Error() string { return e.Message }

// TargetBlockedError marks targets rejected by SSRF/network safety policy.
type TargetBlockedError struct {
	Message string
}

func (e *TargetBlockedError) Error() string { return e.Message }

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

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
	cleanHost := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(host), "."))
	cleanHost = strings.TrimPrefix(strings.TrimSuffix(cleanHost, "]"), "[")

	if port == 0 {
		port = 443
	} else if port < 0 || port > 65535 {
		return nil, &ValidationError{Message: fmt.Sprintf("invalid port %d: must be between 1 and 65535", port)}
	}

	resolvedIP, err := i.validateAndResolve(ctx, cleanHost)
	if err != nil {
		return nil, err
	}

	// Dial the validated IP directly to prevent DNS rebinding TOCTOU.
	dialAddr := net.JoinHostPort(resolvedIP.String(), strconv.Itoa(port))
	targetAddr := net.JoinHostPort(cleanHost, strconv.Itoa(port))

	serverName := strings.TrimSpace(sni)
	if serverName == "" {
		serverName = cleanHost
	}

	timeout := time.Duration(i.config.TLSProbeTimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 8 * time.Second
	}

	dialer := &net.Dialer{Timeout: timeout}

	// We probe with InsecureSkipVerify: true so we can inspect self-signed lab certificates
	// without connection failure, then perform manual verification below and report explicitly.
	// NextProtos advertises standard ALPN tokens (h2, http/1.1) for accurate CDN/WAF negotiation.
	tlsConfig := &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true,
		NextProtos:         []string{"h2", "http/1.1"},
	}

	tlsDialer := &tls.Dialer{
		NetDialer: dialer,
		Config:    tlsConfig,
	}

	rawConn, err := tlsDialer.DialContext(ctx, "tcp", dialAddr)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, fmt.Errorf("TLS handshake timed out to %s after %s", targetAddr, timeout)
		}
		return nil, fmt.Errorf("TLS handshake failed to %s: %w", targetAddr, err)
	}
	conn, ok := rawConn.(*tls.Conn)
	if !ok {
		_ = rawConn.Close()
		return nil, fmt.Errorf("unexpected connection type returned for %s", targetAddr)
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

	// Test chain verification against system roots and report status explicitly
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
		Host:                 cleanHost,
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

// validateAndResolve validates host format, resolves DNS once within ctx, enforces SSRF
// guardrails on every resolved IP, and returns the IP to dial.
func (i *TLSInspector) validateAndResolve(ctx context.Context, host string) (netip.Addr, error) {
	if host == "" {
		return netip.Addr{}, &ValidationError{Message: "host cannot be empty"}
	}

	// Reject CIDR ranges, wildcards, URL schemes, paths, queries, fragments, and whitespace.
	if strings.ContainsAny(host, "/*?#% \t\r\n") {
		return netip.Addr{}, &ValidationError{Message: fmt.Sprintf("invalid host format '%s': enter a bare hostname or IP without URL scheme, path, CIDR, or wildcard", host)}
	}

	// Allow colons only for valid IPv6 literals.
	if parsedIP, err := netip.ParseAddr(host); err == nil {
		unmapped := parsedIP.Unmap()
		if err := i.validateIP(unmapped); err != nil {
			return netip.Addr{}, err
		}
		return unmapped, nil
	}
	if strings.Contains(host, ":") {
		return netip.Addr{}, &ValidationError{Message: fmt.Sprintf("invalid host format '%s': put the port in the port field, not inside the host", host)}
	}

	ipAddrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("DNS lookup failed for '%s': %w", host, err)
	}
	if len(ipAddrs) == 0 {
		return netip.Addr{}, fmt.Errorf("DNS lookup returned no IP addresses for '%s'", host)
	}

	var firstValid netip.Addr
	for _, ipAddr := range ipAddrs {
		addr, ok := netip.AddrFromSlice(ipAddr.IP)
		if !ok {
			continue
		}
		unmapped := addr.Unmap()
		if err := i.validateIP(unmapped); err != nil {
			return netip.Addr{}, err
		}
		if !firstValid.IsValid() {
			firstValid = unmapped
		}
	}

	if !firstValid.IsValid() {
		return netip.Addr{}, fmt.Errorf("no valid IP address resolved for '%s'", host)
	}

	return firstValid, nil
}

func (i *TLSInspector) validateIP(ip netip.Addr) error {
	// Unconditionally block unspecified, link-local (incl. cloud metadata 169.254.169.254), and multicast addresses.
	if ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return &TargetBlockedError{Message: fmt.Sprintf("probes to link-local, metadata, unspecified, or multicast IP %s are strictly forbidden", ip.String())}
	}

	// Loopback check (127.0.0.0/8, ::1)
	if ip.IsLoopback() && !i.config.AllowLocalhostLabProbes {
		return &TargetBlockedError{Message: "probes to loopback addresses are disabled by policy"}
	}

	// Private RFC 1918 / IPv6 ULA / CGNAT (RFC 6598) networks check
	if (ip.IsPrivate() || cgnatPrefix.Contains(ip)) && !ip.IsLoopback() && !i.config.AllowPrivateNetworkProbes {
		return &TargetBlockedError{Message: fmt.Sprintf("probes to private/internal network IP %s are disabled by policy", ip.String())}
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
