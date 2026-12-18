package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"

	"github.com/jackc/pgx/v5"
)

type Option struct {
	ID           string `json:"id"`
	Kind         string `json:"kind"`
	Label        string `json:"label,omitempty"`
	Bootstrap    bool   `json:"bootstrap,omitempty"`
	SetupURL     string `json:"setup_url,omitempty"`
	WorkspaceURL string `json:"workspace_url,omitempty"`
}

type ProviderSettings struct {
	Label   string `json:"label"`
	Enabled bool   `json:"enabled"`
}

type Profile struct {
	Option
	Enabled    bool   `json:"enabled"`
	Tested     bool   `json:"tested"`
	Blocked    bool   `json:"blocked"`
	Issuer     string `json:"issuer"`
	ClientID   string `json:"client_id"`
	Callback   string `json:"callback"`
	Source     string `json:"source"`
	CAUploaded bool   `json:"ca_uploaded"`
}

type settings struct {
	ProviderSettings
	tested  string
	deleted bool
}

type cachedProfile struct {
	revision string
	provider *Provider
}

func (s *Service) Options(ctx context.Context) ([]Option, error) {
	out := make([]Option, 0, len(s.order)+1)
	if !s.localEnabled() {
		for _, id := range s.order {
			cfg := s.profiles[id]
			out = append(out, Option{ID: id, Kind: cfg.Kind, Label: cfg.Label})
		}
		return out, nil
	}
	err := s.directory.read(ctx, func(tx pgx.Tx) error {
		var pending bool
		if err := tx.QueryRow(ctx, "SELECT NOT EXISTS (SELECT 1 FROM iam.local_administrator)").Scan(&pending); err != nil {
			return err
		}
		out = append(out, Option{ID: localProvider, Kind: localProvider, Bootstrap: pending,
			SetupURL: s.setupOrigin, WorkspaceURL: s.origin})
		all, err := s.catalog(ctx, tx)
		if err != nil {
			return err
		}
		for _, entry := range all {
			if entry.state.allows(entry.cfg, profileRevision(entry.cfg)) {
				out = append(out, Option{ID: entry.cfg.ID, Kind: entry.cfg.Kind, Label: entry.state.Label})
			}
		}
		return nil
	})
	return out, err
}

func (state settings) allows(cfg ProviderConfig, revision string) bool {
	return !state.deleted && state.Enabled && revision != "" &&
		(state.tested == "" && !cfg.Disabled && !cfg.Managed || state.tested == revision)
}

func profileRevision(cfg ProviderConfig) string {
	if cfg.Kind == "openshift" && !cfg.ExactCallbackVerified {
		return ""
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return ""
	}
	sum := sha256.New()
	sum.Write(raw)
	if cfg.Managed {
		sum.Write([]byte("\x00" + cfg.Callback))
	}
	if cfg.registered {
		digest := sha256.Sum256([]byte(cfg.caPEM))
		sum.Write([]byte("\x00registered-oidc-v1"))
		sum.Write(digest[:])
	}
	secretFile := cfg.ClientSecretFile
	if len(cfg.credential) > 0 {
		sum.Write([]byte("\x00provider-credential-v1\x00" + cfg.source + "\x00"))
		sum.Write(cfg.credential)
		secretFile = ""
	}
	for _, path := range []string{secretFile, cfg.CAFile} {
		if path == "" {
			continue
		}
		raw, err := os.ReadFile(path)
		if err != nil || len(raw) > 256<<10 {
			return ""
		}
		digest := sha256.Sum256(raw)
		sum.Write(digest[:])
	}
	return hex.EncodeToString(sum.Sum(nil))
}

func (s *Service) activeProvider(ctx context.Context, id string, callback bool) (*Provider, error) {
	if !s.localEnabled() {
		if p := s.byID[id]; p != nil {
			return p, nil
		}
		return nil, ErrProvider
	}
	var entry catalogProfile
	err := s.directory.read(ctx, func(tx pgx.Tx) error {
		var err error
		entry, err = s.catalogEntry(ctx, tx, id, callback)
		return err
	})
	if err != nil {
		return nil, err
	}
	revision := profileRevision(entry.cfg)
	if !entry.state.allows(entry.cfg, revision) {
		return nil, ErrNotFound
	}
	return s.profile(ctx, entry.cfg, revision)
}

func (s *Service) profile(ctx context.Context, cfg ProviderConfig, revision string) (*Provider, error) {
	if revision == "" {
		return nil, ErrProvider
	}
	s.profileMu.Lock()
	cached := s.profileCache[cfg.ID]
	s.profileMu.Unlock()
	if cached.revision == revision {
		return cached.provider, nil
	}
	p, err := s.loadProvider(ctx, cfg, s.origin)
	if err != nil {
		return nil, err
	}
	if profileRevision(cfg) != revision {
		p.client.CloseIdleConnections()
		return nil, ErrProvider
	}
	s.profileMu.Lock()
	defer s.profileMu.Unlock()
	cached = s.profileCache[cfg.ID]
	if cached.revision == revision {
		p.client.CloseIdleConnections()
		return cached.provider, nil
	}
	if cached.provider != nil {
		cached.provider.client.CloseIdleConnections()
	}
	p.revision = revision
	s.profileCache[cfg.ID] = cachedProfile{revision, p}
	return p, nil
}

func (s *Service) sessionProviderAllowed(ctx context.Context, tx pgx.Tx, session Session) error {
	var id string
	err := tx.QueryRow(ctx, "SELECT provider_id FROM iam.principals WHERE id=$1 AND enabled", session.PrincipalID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNoSession
	}
	if err != nil {
		return err
	}
	if id == localProvider {
		var revision string
		err = tx.QueryRow(ctx, "SELECT revision::text FROM iam.local_accounts WHERE principal_id=$1", session.PrincipalID).Scan(&revision)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && session.ProviderRevision != revision {
			return ErrNoSession
		}
		return err
	}
	entry, err := s.catalogEntry(ctx, tx, id, false)
	if err != nil {
		return ErrNoSession
	}
	revision := profileRevision(entry.cfg)
	if !entry.state.allows(entry.cfg, revision) || entry.cfg.Managed && session.ProviderRevision != revision {
		return ErrNoSession
	}
	return nil
}

func (s *Service) requireDevAdmin(ctx context.Context, tx pgx.Tx, session Session) error {
	if !s.localEnabled() {
		return ErrNotFound
	}
	if err := s.sessionProviderAllowed(ctx, tx, session); err != nil {
		return err
	}
	var allowed bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM iam.principals p
		JOIN iam.principal_roles role ON role.principal_id=p.id
		WHERE p.id=$1 AND p.enabled AND p.kind='human' AND role.role='Admin')`, session.PrincipalID).Scan(&allowed)
	if err == nil && !allowed {
		return ErrDenied
	}
	return err
}

func (s *Service) Profiles(ctx context.Context, session Session) ([]Profile, error) {
	out := make([]Profile, 0, len(s.order))
	err := s.directory.read(ctx, func(tx pgx.Tx) error {
		if err := s.requireDevAdmin(ctx, tx, session); err != nil {
			return err
		}
		all, err := s.catalog(ctx, tx)
		if err != nil {
			return err
		}
		for _, entry := range all {
			cfg, state := entry.cfg, entry.state
			revision := profileRevision(cfg)
			out = append(out, Profile{
				Option:  Option{ID: cfg.ID, Kind: cfg.Kind, Label: state.Label},
				Blocked: cfg.Kind == "openshift" && !cfg.ExactCallbackVerified,
				Enabled: state.allows(cfg, revision), Tested: revision != "" && state.tested == revision,
				Issuer: cfg.Issuer, ClientID: cfg.ClientID, Callback: s.callbackURL(cfg), Source: entry.source, CAUploaded: cfg.caPEM != "",
			})
		}
		return nil
	})
	return out, err
}

func (s *Service) SetProfile(ctx context.Context, session Session, id string, input ProviderSettings) error {
	if !validLabel(input.Label, 80) {
		return ErrDenied
	}
	return s.directory.write(ctx, func(tx pgx.Tx) error {
		if err := s.lockProfileCatalog(ctx, tx, session); err != nil {
			return err
		}
		entry, err := s.catalogEntry(ctx, tx, id, false)
		if err != nil {
			return err
		}
		if input.Enabled {
			tag, err := tx.Exec(ctx, `UPDATE iam.provider_settings SET label=$2, enabled=true
				WHERE provider_id=$1 AND tested_revision=$3`, id, input.Label, profileRevision(entry.cfg))
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				return ErrStale
			}
		} else if _, err := tx.Exec(ctx, `INSERT INTO iam.provider_settings(provider_id,label,enabled)
			VALUES ($1,$2,false) ON CONFLICT (provider_id) DO UPDATE SET label=EXCLUDED.label,enabled=false`,
			id, input.Label); err != nil {
			return err
		}
		event := "auth.provider_disabled"
		if input.Enabled {
			event = "auth.provider_enabled"
		}
		return recordProviderEvent(ctx, tx, session.PrincipalID, id, event)
	})
}

func (s *Service) BeginProfileTest(w http.ResponseWriter, r *http.Request, session Session, id string) (string, error) {
	ctx := r.Context()
	cfg, err := s.readTestProfile(ctx, session, id, false)
	if err != nil {
		return "", err
	}
	revision := profileRevision(cfg)
	p, err := s.profile(ctx, cfg, revision)
	if err != nil {
		return "", err
	}
	state, browser, verifier, nonce, err := s.store.start(ctx, "test:"+id+":"+session.CSRF+":"+revision, "", false)
	if err != nil {
		return "", err
	}
	cookie(w, transactionCookie, "", -1)
	cookie(w, testCookie, browser, 300)
	return p.start(state, verifier, nonce) + "#", nil
}

func (s *Service) CompleteProfileTest(w http.ResponseWriter, r *http.Request, id, state, code, issuer string, declined bool) (string, bool, error) {
	browser, present := readCookie(r, testCookie)
	if !present || !s.localEnabled() {
		return "", false, nil
	}
	cookie(w, testCookie, "", -1)
	ctx := r.Context()
	// The provider redirects from a different site. Rebind the one-time callback
	// to the initiating administrator's session and recheck Admin before recording.
	token, _ := readCookie(r, SessionCookie)
	session, err := s.store.get(ctx, token)
	if err != nil {
		return id, true, err
	}
	cfg, err := s.readTestProfile(ctx, session, id, true)
	if err != nil {
		return id, true, err
	}
	id = cfg.ID
	revision := profileRevision(cfg)
	record, err := s.store.use(ctx, "test:"+id+":"+session.CSRF+":"+revision, state, browser)
	if err != nil {
		return id, true, err
	}
	if declined || (issuer != "" && issuer != cfg.Issuer) {
		return id, true, ErrDenied
	}
	p, err := s.profile(ctx, cfg, revision)
	if err != nil {
		return id, true, err
	}
	if _, err := p.exchange(ctx, code, record.Verifier, record.Nonce); err != nil {
		return id, true, err
	}
	label := cfg.Label
	if label == "" {
		label = id
	}
	return id, true, s.directory.write(ctx, func(tx pgx.Tx) error {
		if err := s.lockProfileCatalog(ctx, tx, session); err != nil {
			return err
		}
		current, err := s.catalogEntry(ctx, tx, id, false)
		if err != nil || profileRevision(current.cfg) != revision {
			return ErrStale
		}
		if _, err := tx.Exec(ctx, `INSERT INTO iam.provider_settings(provider_id,label,enabled,tested_revision)
			VALUES ($1,$2,$3,$4) ON CONFLICT (provider_id) DO UPDATE SET tested_revision=EXCLUDED.tested_revision`,
			id, label, !cfg.Disabled, revision); err != nil {
			return err
		}
		return recordProviderEvent(ctx, tx, session.PrincipalID, id, "auth.provider_test_succeeded")
	})
}

func (s *Service) readTestProfile(ctx context.Context, session Session, id string, callback bool) (ProviderConfig, error) {
	var entry catalogProfile
	err := s.directory.read(ctx, func(tx pgx.Tx) error {
		if err := s.requireDevAdmin(ctx, tx, session); err != nil {
			return err
		}
		var err error
		entry, err = s.catalogEntry(ctx, tx, id, callback)
		return err
	})
	return entry.cfg, err
}

func (s *Service) ProfileSources(ctx context.Context, session Session) ([]ProfileSource, error) {
	err := s.directory.read(ctx, func(tx pgx.Tx) error { return s.requireDevAdmin(ctx, tx, session) })
	return s.sourceOptions(), err
}

func recordProviderEvent(ctx context.Context, tx pgx.Tx, actor, id, event string) error {
	_, err := tx.Exec(ctx, "INSERT INTO audit.auth_events(principal_id,provider_id,event_type) VALUES($1,$2,$3)", actor, id, event)
	return err
}
