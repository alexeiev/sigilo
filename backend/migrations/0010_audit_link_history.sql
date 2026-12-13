ALTER TABLE iam.principals ADD COLUMN display_name text
    CHECK (display_name IS NULL OR octet_length(display_name) BETWEEN 1 AND 160);

CREATE INDEX secret_audit_history ON lifecycle.secret_metadata (created_at DESC, id DESC)
    WHERE activated_at IS NOT NULL;
CREATE INDEX secret_creator_consumptions ON lifecycle.secret_metadata (creator_id, terminal_at DESC, id DESC)
    WHERE state = 'consumed' AND activated_at IS NOT NULL;
