package api

import (
	"net/http"

	kemschemes "github.com/cloudflare/circl/kem/schemes"
	signschemes "github.com/cloudflare/circl/sign/schemes"
)

// SchemeCapability describes an available cryptographic scheme.
type SchemeCapability struct {
	ID       string `json:"id"`
	Family   string `json:"family"` // classical, pqc, hybrid
	Standard string `json:"standard,omitempty"`
	Provider string `json:"provider"`
	Note     string `json:"note,omitempty"`
}

// CapabilitiesResponse lists available KEM and digital signature schemes.
type CapabilitiesResponse struct {
	KEMSchemes       []SchemeCapability `json:"kem_schemes"`
	SignatureSchemes []SchemeCapability `json:"signature_schemes"`
}

// HandleCapabilities returns the cryptographic schemes supported by CIRCL and Go stdlib.
func HandleCapabilities() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			RespondError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}

		// Classical primitives from Go stdlib
		kemCaps := []SchemeCapability{
			{ID: "ECDH-X25519", Family: "classical", Provider: "go-stdlib"},
			{ID: "ECDH-P256", Family: "classical", Provider: "go-stdlib"},
			{ID: "ECDH-P384", Family: "classical", Provider: "go-stdlib"},
		}

		// Inspect KEM schemes dynamically available in Cloudflare CIRCL
		for _, s := range kemschemes.All() {
			name := s.Name()
			capEntry := SchemeCapability{
				ID:       name,
				Provider: "cloudflare-circl",
			}

			switch name {
			case "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024":
				capEntry.Family = "pqc"
				capEntry.Standard = "FIPS 203"
				kemCaps = append(kemCaps, capEntry)
			case "X25519MLKEM768", "Kyber768X25519", "Kyber512X25519", "P256Kyber768Draft00":
				capEntry.Family = "hybrid"
				capEntry.Note = "Combines classical ECDH with post-quantum KEM"
				kemCaps = append(kemCaps, capEntry)
			}
		}

		// Classical digital signature primitives from Go stdlib
		sigCaps := []SchemeCapability{
			{ID: "RSA-2048-PSS", Family: "classical", Provider: "go-stdlib"},
			{ID: "RSA-3072-PSS", Family: "classical", Provider: "go-stdlib"},
			{ID: "ECDSA-P256", Family: "classical", Provider: "go-stdlib"},
			{ID: "ECDSA-P384", Family: "classical", Provider: "go-stdlib"},
			{ID: "Ed25519", Family: "classical", Provider: "go-stdlib"},
		}

		// Inspect signature schemes dynamically available in Cloudflare CIRCL
		for _, s := range signschemes.All() {
			name := s.Name()
			capEntry := SchemeCapability{
				ID:       name,
				Provider: "cloudflare-circl",
			}

			switch name {
			case "ML-DSA-44", "ML-DSA-65", "ML-DSA-87":
				capEntry.Family = "pqc"
				capEntry.Standard = "FIPS 204"
				sigCaps = append(sigCaps, capEntry)
			}
		}

		// Controlled dual-signature simulation entry
		sigCaps = append(sigCaps, SchemeCapability{
			ID:       "Ed25519+ML-DSA-65",
			Family:   "hybrid",
			Provider: "composed-circl-stdlib",
			Note:     "Controlled lab dual-signature simulation",
		})

		res := CapabilitiesResponse{
			KEMSchemes:       kemCaps,
			SignatureSchemes: sigCaps,
		}

		RespondJSON(w, http.StatusOK, res)
	}
}
