package apiauth

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"sigilo/backend/internal/operational"
)

const (
	PAT     = "pat"
	IDP     = "idp"
	Create  = "secrets:create"
	Read    = "secrets:read"
	Revoke  = "secrets:revoke"
	Consume = "secrets:consume"
)

var ErrDenied = errors.New("API credential not authorized")

type Credential struct {
	Kind, TokenID string
	Until         time.Time
}

type key struct{}

func WithCredential(ctx context.Context, credential Credential) context.Context {
	return context.WithValue(ctx, key{}, credential)
}

func FromContext(ctx context.Context) Credential {
	credential, _ := ctx.Value(key{}).(Credential)
	return credential
}

func ValidScope(scope string) bool {
	return scope == Create || scope == Read || scope == Revoke || scope == Consume
}

// Check revalidates the live API policy and PAT, taking the same locks as
// revocation and policy changes. It never needs a credential fingerprint.
func Check(ctx context.Context, tx pgx.Tx, actor, scope string, credential Credential) (time.Time, error) {
	if credential.Kind == "" {
		return time.Time{}, nil
	}
	if !time.Now().Add(operational.ClockError).Before(credential.Until) {
		return time.Time{}, ErrDenied
	}
	switch credential.Kind {
	case PAT:
		if scope == Consume {
			return time.Time{}, ErrDenied
		}
		var until *time.Time
		err := tx.QueryRow(ctx, `SELECT iam.check_api_token($1::text::uuid,$2::text::uuid,$3)`,
			credential.TokenID, actor, scope).Scan(&until)
		if err != nil {
			return time.Time{}, err
		}
		if until == nil {
			return time.Time{}, ErrDenied
		}
		if until.Before(credential.Until) {
			return *until, nil
		}
	case IDP:
		var allowed bool
		err := tx.QueryRow(ctx, `SELECT cfg.api_enabled AND EXISTS (
			SELECT 1 FROM iam.principals p JOIN iam.principal_grants g ON g.principal_id=p.id
			WHERE p.id=$1::text::uuid AND p.enabled AND
				CASE WHEN $2='recipient' THEN p.kind='human' AND g.capability='recipient'
				     WHEN $2='' THEN g.capability IN ('create','read','revoke','recipient')
				     ELSE g.capability=$2 END)
			FROM control.lock_api_policy() cfg`, actor, capability(scope)).Scan(&allowed)
		if err != nil {
			return time.Time{}, err
		}
		if !allowed {
			return time.Time{}, ErrDenied
		}
	default:
		return time.Time{}, ErrDenied
	}
	return credential.Until, nil
}

func capability(scope string) string {
	if scope == Consume {
		return "recipient"
	}
	return strings.TrimPrefix(scope, "secrets:")
}
