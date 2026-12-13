package main

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

// Use local messages. A proxy or API response body can contain untrusted text.
func requestRefused(response *http.Response, method, path string) error {
	consume := path == secrets+"/consume"
	operation, permission := "read links", "secrets:read (Consult own links)"
	switch {
	case method == http.MethodPost && !consume:
		operation, permission = "create links", "secrets:create (Create links)"
	case method == http.MethodDelete:
		operation, permission = "revoke links", "secrets:revoke (Revoke own links)"
	}

	var message string
	switch response.StatusCode {
	case http.StatusBadRequest:
		switch {
		case consume:
			message = "The server rejected the link. Copy the complete original link"
		case method == http.MethodPost:
			message = "The server rejected creation. Check the allowed lifetime and maximum secret size"
		case method == http.MethodDelete:
			message = "The server rejected the link ID. Copy the ID from list or create --json"
		default:
			message = "The server rejected the request. Check the ID or filters. If using a cursor, start over with the same filter and page size"
		}
	case http.StatusUnauthorized:
		if consume {
			message = "The credential was rejected. Open the link in the browser to sign in, or use a valid recipient access token for this Sigilo instance"
		} else {
			message = "The token was rejected. Check the Sigilo URL and replace the token if it expired or was revoked"
		}
	case http.StatusForbidden:
		if consume {
			message = "Permission denied to reveal this link. Open it in the browser to sign in, or use a recipient access token with secrets:consume"
		} else {
			message = "Permission denied to " + operation + ". Use a token with " + permission + " and verify that your account has access"
			if method == http.MethodPost {
				message += ". For public links, check whether public sharing is enabled"
			}
		}
	case http.StatusNotFound, http.StatusGone:
		switch {
		case consume:
			message = "Link unavailable. It may require sign-in, have been viewed, expired or revoked. If sign-in is required, open the original link in the browser"
		case path == secrets || path == secrets+"/summary" || strings.HasPrefix(path, secrets+"?"):
			message = "This operation is unavailable at the configured URL. Check that the URL points to a compatible Sigilo instance"
		default:
			message = "Link not found for this account. Check the ID and the account that created the link"
		}
	case http.StatusRequestEntityTooLarge:
		message = "The server rejected the size of the request. For creation, use a smaller secret"
	case http.StatusTooManyRequests:
		message = "Request limit reached. Wait before trying again"
		if seconds, err := strconv.Atoi(response.Header.Get("Retry-After")); err == nil && seconds > 0 {
			message = fmt.Sprintf("Request limit reached. Wait %d seconds before trying again", seconds)
		}
	default:
		switch {
		case response.StatusCode >= 500 && method != http.MethodGet:
			message = "Sigilo or its gateway is unavailable. The operation may have taken effect. Check its state before repeating it"
		case response.StatusCode >= 500:
			message = "Sigilo or its gateway is unavailable. Try again when the service is back"
		default:
			message = "Unexpected response from the server. Check the Sigilo URL and CLI version"
		}
	}
	return fmt.Errorf("%s (HTTP %d).", message, response.StatusCode)
}
