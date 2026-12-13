package secretproto

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	CreateLimit  = 24 * 1024
	ConsumeLimit = 1024
	MaxPlaintext = 16 * 1024
)

var (
	ErrInvalid  = errors.New("invalid request")
	ErrOversize = errors.New("request too large")
	ErrMedia    = errors.New("unsupported media type")
	base64URL   = base64.RawURLEncoding.Strict()
	uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
)

type Envelope struct {
	Version    int    `json:"crypto_version"`
	Algorithm  string `json:"algorithm"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

type Creation struct {
	Envelope
	TTLSeconds   *int   `json:"ttl_seconds,omitempty"`
	AccessPolicy string `json:"access_policy"`
}

type Consumption struct {
	Token string `json:"consumption_token"`
}

func (e Envelope) Validate(max int) error {
	if e.Version != 1 || e.Algorithm != "AES-256-GCM" || len(e.Nonce) != 16 {
		return ErrInvalid
	}
	if len(e.Ciphertext) > base64URL.EncodedLen(max+16) {
		return ErrOversize
	}
	if _, err := decode(e.Nonce); err != nil {
		return ErrInvalid
	}
	raw, err := decode(e.Ciphertext)
	if err != nil || len(raw) < 17 || len(raw) > max+16 {
		return ErrInvalid
	}
	return nil
}

func decode(value string) ([]byte, error) {
	out, err := base64URL.DecodeString(value)
	if err != nil || base64URL.EncodeToString(out) != value {
		return nil, ErrInvalid
	}
	return out, nil
}

func TokenDigest(value string) ([32]byte, error) {
	if len(value) != 43 {
		return [32]byte{}, ErrInvalid
	}
	raw, err := decode(value)
	if err != nil || len(raw) != 32 {
		return [32]byte{}, ErrInvalid
	}
	return sha256.Sum256(raw), nil
}

func NewToken() (string, [32]byte) {
	var token [32]byte
	rand.Read(token[:])
	return base64URL.EncodeToString(token[:]), sha256.Sum256(token[:])
}

func NewID() string {
	var id [16]byte
	rand.Read(id[:])
	id[6] = (id[6] & 0x0f) | 0x40
	id[8] = (id[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:])
}

func ValidID(id string) bool { return uuidPattern.MatchString(id) }

func DecodeCreation(r *http.Request) (Creation, error) {
	var req Creation
	err := DecodeRequest(r, CreateLimit, &req, "crypto_version", "algorithm", "nonce", "ciphertext", "ttl_seconds", "access_policy")
	if err == nil && req.AccessPolicy != "public" && req.AccessPolicy != "authenticated" {
		err = ErrInvalid
	}
	if err == nil {
		err = req.Envelope.Validate(MaxPlaintext)
	}
	return req, err
}

func DecodeConsumption(r *http.Request) (Consumption, error) {
	var req Consumption
	err := DecodeRequest(r, ConsumeLimit, &req, "consumption_token")
	return req, err
}

func DecodeEnvelope(data []byte) (Envelope, error) {
	var e Envelope
	err := DecodeObject(data, &e, "crypto_version", "algorithm", "nonce", "ciphertext")
	if err == nil {
		err = e.Validate(MaxPlaintext)
	}
	return e, err
}

func DecodeRequest(r *http.Request, max int64, destination any, allowed ...string) error {
	return decodeRequest(r, max, destination, false, allowed...)
}

func DecodeRequiredRequest(r *http.Request, max int64, destination any, required ...string) error {
	return decodeRequest(r, max, destination, true, required...)
}

func decodeRequest(r *http.Request, max int64, destination any, required bool, allowed ...string) error {
	media, options, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	encoding := r.Header.Get("Content-Encoding")
	if err != nil || media != "application/json" || (encoding != "" && encoding != "identity") {
		return ErrMedia
	}
	for name, value := range options {
		if name != "charset" || !strings.EqualFold(value, "utf-8") {
			return ErrMedia
		}
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, max+1))
	if err != nil {
		return ErrInvalid
	}
	if int64(len(body)) > max {
		return ErrOversize
	}
	return decodeObject(body, destination, required, allowed...)
}

func DecodeObject(body []byte, destination any, allowed ...string) error {
	return decodeObject(body, destination, false, allowed...)
}

func decodeObject(body []byte, destination any, required bool, allowed ...string) error {
	if !utf8.Valid(body) {
		return ErrInvalid
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	first, err := decoder.Token()
	if err != nil || first != json.Delim('{') {
		return ErrInvalid
	}
	keys := make(map[string]bool, len(allowed))
	for _, key := range allowed {
		keys[key] = true
	}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return ErrInvalid
		}
		key, ok := token.(string)
		if !ok || !keys[key] {
			return ErrInvalid
		}
		delete(keys, key)
		var value json.RawMessage
		if err = decoder.Decode(&value); err != nil || bytes.Equal(value, []byte("null")) {
			return ErrInvalid
		}
	}
	if end, err := decoder.Token(); err != nil || end != json.Delim('}') || (required && len(keys) != 0) {
		return ErrInvalid
	}
	if json.Unmarshal(body, destination) != nil {
		return ErrInvalid
	}
	return nil
}
