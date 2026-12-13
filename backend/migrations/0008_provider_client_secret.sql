ALTER TABLE iam.provider_settings
    ADD COLUMN client_secret_ciphertext bytea
        CHECK (octet_length(client_secret_ciphertext) BETWEEN 29 AND 2076);
