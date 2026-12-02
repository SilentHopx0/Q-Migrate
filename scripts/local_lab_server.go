package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"time"
)

// This script starts an isolated local TLS test server on 127.0.0.1:8443
// generating ephemeral in-memory RSA-2048 / SHA-256 certificates so you
// can test Q-Migrate's TLS discovery locally without touching external networks.
func main() {
	log.Println("[INFO] Generating ephemeral test certificate (RSA-2048 + SHA256)...")

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		log.Fatalf("Failed to generate RSA key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(2026),
		Subject: pkix.Name{
			CommonName:   "lab.local",
			Organization: []string{"Q-Migrate Local Lab"},
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		DNSNames:              []string{"lab.local", "localhost"},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &priv.PublicKey, priv)
	if err != nil {
		log.Fatalf("Failed to create certificate: %v", err)
	}

	tlsCert := tls.Certificate{
		Certificate: [][]byte{certDER},
		PrivateKey:  priv,
	}

	server := &http.Server{
		Addr: "127.0.0.1:8443",
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprintln(w, "Q-Migrate Local Lab TLS Server OK")
		}),
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{tlsCert},
			MinVersion:   tls.VersionTLS12,
		},
	}

	fmt.Println("==================================================================")
	fmt.Println("  Q-Migrate Local Lab Server is listening on https://127.0.0.1:8443")
	fmt.Println("  You can scan target '127.0.0.1' port '8443' in Q-Migrate UI!")
	fmt.Println("  Press Ctrl+C to terminate.")
	fmt.Println("==================================================================")

	if err := server.ListenAndServeTLS("", ""); err != nil {
		log.Fatalf("Server stopped: %v", err)
	}
}
