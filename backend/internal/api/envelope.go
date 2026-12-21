package api

import (
	"encoding/json"
	"log"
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

// RespondInternalError logs the detailed internal error server-side and returns a generic error message to the client.
func RespondInternalError(w http.ResponseWriter, code, publicMessage string, err error) {
	if err != nil {
		log.Printf("[ERROR] %s: %v", code, err)
	}
	RespondError(w, http.StatusInternalServerError, code, publicMessage, nil)
}
