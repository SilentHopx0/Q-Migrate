package api

import (
	"encoding/json"
	"net/http"
	"time"
)

// Meta provides uniform metadata for responses.
type Meta struct {
	Timestamp string `json:"timestamp"`
}

// APIError represents structured error details conforming to API_SPECIFICATION.md.
type APIError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Details any    `json:"details,omitempty"`
}

// Envelope wraps all successful responses.
type Envelope struct {
	Data any   `json:"data"`
	Meta *Meta `json:"meta"`
}

// ErrorEnvelope wraps all error responses.
type ErrorEnvelope struct {
	Error *APIError `json:"error"`
}

// RespondJSON writes a standard JSON success response envelope.
func RespondJSON(w http.ResponseWriter, statusCode int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(statusCode)

	env := Envelope{
		Data: data,
		Meta: &Meta{
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		},
	}

	_ = json.NewEncoder(w).Encode(env)
}

// RespondError writes a standard JSON error response envelope.
func RespondError(w http.ResponseWriter, statusCode int, code, message string, details any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(statusCode)

	env := ErrorEnvelope{
		Error: &APIError{
			Code:    code,
			Message: message,
			Details: details,
		},
	}

	_ = json.NewEncoder(w).Encode(env)
}
