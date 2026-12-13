package auth

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"sigilo/backend/internal/secretproto"
)

type Connection struct {
	Source   string  `json:"source"`
	Kind     string  `json:"kind,omitempty"`
	CAPEM    *string `json:"ca_pem,omitempty"`
	Issuer   string  `json:"issuer"`
	ClientID string  `json:"client_id"`
	Callback string  `json:"callback"`
}

type ProfileInput struct {
	Connection
	Label        string `json:"label"`
	ClientSecret string `json:"client_secret"`
}

type ProfileSource struct {
	ID                 string `json:"id"`
	Kind               string `json:"kind"`
	Issuer             string `json:"issuer"`
	ClientID           string `json:"client_id"`
	CredentialEditable bool   `json:"credential_editable"`
}

func (s *Service) sourceOptions() []ProfileSource {
	sources := make([]ProfileSource, 0, len(s.order))
	for _, id := range s.order {
		cfg := s.profiles[id]
		sources = append(sources, ProfileSource{id, cfg.Kind, cfg.Issuer, cfg.ClientID, editableCredential(cfg)})
	}
	return sources
}

func (s *Service) callbackURL(cfg ProviderConfig) string {
	if cfg.Callback != "" {
		return cfg.Callback
	}
	return s.origin + "/auth/callback/" + cfg.ID
}

func (s *Service) connectionConfig(id string, input Connection) (ProviderConfig, error) {
	const prefix = "/auth/callback/"
	alias, valid := strings.CutPrefix(input.Callback, s.origin+prefix)
	if !providerID.MatchString(alias) || !valid || alias == localProvider ||
		!providerID.MatchString(id) || id == localProvider || id == "sources" ||
		!validLabel(input.ClientID, 256) || len(input.ClientID) > 256 {
		return ProviderConfig{}, secretproto.ErrInvalid
	}
	if _, exists := s.profiles[alias]; exists && alias != id {
		return ProviderConfig{}, secretproto.ErrInvalid
	}
	var cfg ProviderConfig
	if input.Source == "" {
		origin, err := registrationIssuer(input.Issuer)
		if err != nil || strings.TrimSuffix(origin, ":443") == strings.TrimSuffix(s.origin, ":443") || !isOIDC(input.Kind) || len(s.providerNetworks) == 0 {
			return ProviderConfig{}, secretproto.ErrInvalid
		}
		if _, provisioned := s.profiles[id]; provisioned {
			return ProviderConfig{}, secretproto.ErrInvalid
		}
		ca := ""
		if input.CAPEM != nil {
			ca = *input.CAPEM
		}
		cfg = ProviderConfig{
			Kind: input.Kind, Issuer: input.Issuer, AllowedOrigins: []string{origin},
			Disabled: true, registered: true, caPEM: ca,
		}
	} else {
		var ok bool
		cfg, ok = s.profiles[input.Source]
		if !ok || input.Issuer != cfg.Issuer || input.Kind != "" || input.CAPEM != nil {
			return ProviderConfig{}, secretproto.ErrInvalid
		}
		if cfg.Kind == "openshift" || cfg.APIAudience != "" {
			if id != cfg.ID || input.ClientID != cfg.ClientID || input.Callback != s.callbackURL(cfg) {
				return ProviderConfig{}, secretproto.ErrInvalid
			}
		}
	}
	// The provider and exact callback are fixed for the login transaction.
	cfg.ID, cfg.ClientID = id, input.ClientID
	cfg.Callback = input.Callback
	cfg.Managed = true
	return cfg, nil
}

func validLabel(value string, maxLength int) bool {
	return strings.TrimSpace(value) == value && value != "" && utf8.ValidString(value) &&
		utf8.RuneCountInString(value) <= maxLength &&
		!strings.ContainsFunc(value, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) })
}

func (s *Service) catalog(ctx context.Context, tx pgx.Tx) ([]catalogProfile, error) {
	result := make([]catalogProfile, 0, len(s.order))
	rows, err := tx.Query(ctx, `SELECT provider_id,label,enabled,coalesce(tested_revision,''),connection,deleted,client_secret_ciphertext
		FROM iam.provider_settings ORDER BY provider_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	known := make(map[string]bool)
	for rows.Next() {
		var id string
		var state settings
		var raw, credential []byte
		if err := rows.Scan(&id, &state.Label, &state.Enabled, &state.tested, &raw, &state.deleted, &credential); err != nil {
			return nil, err
		}
		known[id] = true
		cfg, ok := s.profiles[id]
		source := id
		if raw != nil && !state.deleted {
			var connection Connection
			if json.Unmarshal(raw, &connection) != nil {
				return nil, ErrUnavailable
			}
			cfg, err = s.connectionConfig(id, connection)
			ok, source = err == nil, connection.Source
		}
		if ok && !state.deleted {
			cfg.credential, cfg.source = credential, source
			result = append(result, catalogProfile{cfg, state, source})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, id := range s.order {
		if !known[id] {
			cfg := s.profiles[id]
			result = append(result, catalogProfile{cfg, settings{ProviderSettings: ProviderSettings{Label: cfg.Label, Enabled: !cfg.Disabled}}, id})
		}
	}
	slices.SortFunc(result, func(a, b catalogProfile) int { return strings.Compare(a.cfg.ID, b.cfg.ID) })
	return result, nil
}

type catalogProfile struct {
	cfg    ProviderConfig
	state  settings
	source string
}

func (s *Service) catalogEntry(ctx context.Context, tx pgx.Tx, key string, callback bool) (catalogProfile, error) {
	all, err := s.catalog(ctx, tx)
	if err != nil {
		return catalogProfile{}, err
	}
	for _, entry := range all {
		if callback && s.callbackURL(entry.cfg) == s.origin+"/auth/callback/"+key || !callback && entry.cfg.ID == key {
			return entry, nil
		}
	}
	return catalogProfile{}, ErrNotFound
}

func (s *Service) SaveProfile(ctx context.Context, session Session, id string, input ProfileInput, create bool) error {
	input.Label = strings.TrimSpace(input.Label)
	cfg, err := s.connectionConfig(id, input.Connection)
	if err != nil || !validLabel(input.Label, 80) {
		return secretproto.ErrInvalid
	}
	if cfg.caPEM != "" {
		if _, err := parseProviderCA(cfg.caPEM); err != nil {
			return err
		}
	}
	return s.directory.write(ctx, func(tx pgx.Tx) error {
		if err := s.lockProfileCatalog(ctx, tx, session); err != nil {
			return err
		}
		var known bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM iam.provider_settings WHERE provider_id=$1)", id).Scan(&known); err != nil {
			return err
		}
		_, provisioned := s.profiles[id]
		entry, err := s.catalogEntry(ctx, tx, id, false)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		if create && (known || provisioned) || !create && err != nil {
			return ErrStale
		}
		identityChanged := !create && (input.Source != entry.source ||
			input.Issuer != entry.cfg.Issuer || cfg.Kind != entry.cfg.Kind)
		if identityChanged {
			var mapped bool
			if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM iam.principals WHERE provider_id=$1)", id).Scan(&mapped); err != nil {
				return err
			}
			if mapped || entry.cfg.Kind == "openshift" || entry.cfg.APIAudience != "" {
				return ErrStale
			}
		}
		var historical int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM iam.provider_settings").Scan(&historical); err != nil {
			return err
		}
		all, err := s.catalog(ctx, tx)
		if err != nil {
			return err
		}
		if create && (len(all) >= 16 || historical >= 128) {
			return ErrStale
		}
		for _, other := range all {
			if other.cfg.ID != id && s.callbackURL(other.cfg) == input.Callback {
				return ErrStale
			}
		}
		sameClient := !create && !identityChanged && entry.cfg.ClientID == input.ClientID
		if cfg.registered && !identityChanged && input.CAPEM == nil {
			cfg.caPEM = entry.cfg.caPEM
		}
		if cfg.registered {
			input.CAPEM = &cfg.caPEM
		}
		if sameClient && cfg.caPEM == entry.cfg.caPEM && s.callbackURL(entry.cfg) == input.Callback && input.ClientSecret == "" {
			if _, err := tx.Exec(ctx, `INSERT INTO iam.provider_settings(provider_id,label,enabled)
				VALUES($1,$2,$3) ON CONFLICT(provider_id) DO UPDATE SET label=EXCLUDED.label`,
				id, input.Label, entry.state.Enabled); err != nil {
				return err
			}
		} else {
			var credential []byte
			if sameClient {
				credential = entry.cfg.credential
			}
			if input.ClientSecret != "" {
				var err error
				credential, err = s.sealProviderCredential(cfg, input.Source, input.ClientSecret)
				if err != nil {
					return err
				}
			}
			if len(credential) == 0 && (cfg.registered || !sameClient && input.ClientID != s.profiles[input.Source].ClientID) {
				return secretproto.ErrInvalid
			}
			raw, _ := json.Marshal(input.Connection)
			if _, err := tx.Exec(ctx, `INSERT INTO iam.provider_settings(provider_id,label,enabled,connection,client_secret_ciphertext)
				VALUES($1,$2,false,$3,$4) ON CONFLICT(provider_id) DO UPDATE SET label=EXCLUDED.label,
				enabled=false,tested_revision=NULL,connection=EXCLUDED.connection,client_secret_ciphertext=EXCLUDED.client_secret_ciphertext`,
				id, input.Label, raw, credential); err != nil {
				return err
			}
		}
		event := "auth.provider_updated"
		if create {
			event = "auth.provider_created"
		}
		return recordProviderEvent(ctx, tx, session.PrincipalID, id, event)
	})
}

func (s *Service) DeleteProfile(ctx context.Context, session Session, id string) error {
	return s.directory.write(ctx, func(tx pgx.Tx) error {
		if err := s.lockProfileCatalog(ctx, tx, session); err != nil {
			return err
		}
		if _, err := s.catalogEntry(ctx, tx, id, false); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO iam.provider_settings(provider_id,label,enabled,deleted) VALUES($1,$1,false,true)
			ON CONFLICT(provider_id) DO UPDATE SET enabled=false, deleted=true, tested_revision=NULL, connection=NULL, client_secret_ciphertext=NULL`, id); err != nil {
			return err
		}
		return recordProviderEvent(ctx, tx, session.PrincipalID, id, "auth.provider_deleted")
	})
}

func (s *Service) lockProfileCatalog(ctx context.Context, tx pgx.Tx, session Session) error {
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(915136078)"); err != nil {
		return err
	}
	return s.requireDevAdmin(ctx, tx, session)
}
