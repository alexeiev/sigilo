package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"sigilo/backend/internal/auth"
	"sigilo/backend/internal/lifecycle"
	"sigilo/backend/internal/secretproto"
)

type Problem struct {
	Type          string `json:"type"`
	Title         string `json:"title"`
	Status        int    `json:"status"`
	Code          string `json:"code"`
	CorrelationID string `json:"correlation_id"`
}

func WriteError(w http.ResponseWriter, err error) {
	var quota auth.QuotaExceeded
	status, code := http.StatusServiceUnavailable, "unavailable"
	switch {
	case errors.As(err, &quota):
		status, code = http.StatusTooManyRequests, "rate_limited"
		w.Header().Set("Retry-After", strconv.Itoa(quota.RetryAfter))
	case errors.Is(err, secretproto.ErrInvalid):
		status, code = http.StatusBadRequest, "invalid_request"
	case errors.Is(err, secretproto.ErrOversize):
		status, code = http.StatusRequestEntityTooLarge, "request_too_large"
	case errors.Is(err, secretproto.ErrMedia):
		status, code = http.StatusUnsupportedMediaType, "unsupported_media"
	case errors.Is(err, auth.ErrNoSession):
		status, code = http.StatusUnauthorized, "invalid_credentials"
	case errors.Is(err, auth.ErrProvider), errors.Is(err, auth.ErrNotFound):
		status, code = http.StatusNotFound, "not_found"
	case errors.Is(err, auth.ErrAccountConflict):
		status, code = http.StatusConflict, "account_conflict"
	case errors.Is(err, auth.ErrStale):
		status, code = http.StatusPreconditionFailed, "stale_version"
	case errors.Is(err, auth.ErrPrecondition):
		status, code = http.StatusPreconditionRequired, "precondition_required"
	case errors.Is(err, lifecycle.ErrDenied), errors.Is(err, auth.ErrDenied):
		status, code = http.StatusForbidden, "forbidden"
	case errors.Is(err, lifecycle.ErrGone):
		status, code = http.StatusNotFound, "link_unavailable"
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(Problem{
		Type: "urn:sigilo:problem:" + code, Title: http.StatusText(status),
		Status: status, Code: code, CorrelationID: secretproto.NewID(),
	})
}
