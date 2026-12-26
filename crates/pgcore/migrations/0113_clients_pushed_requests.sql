-- Whether every request of a client must be one it pushed first. A constant
-- default: the table is not rewritten. A client that registered itself is
-- never bound to it, nor a public client, which cannot push.
ALTER TABLE clients
    ADD COLUMN require_pushed_authorization_requests boolean NOT NULL DEFAULT false,
    ADD CONSTRAINT clients_registered_push_not_required CHECK (
        NOT self_registered OR NOT require_pushed_authorization_requests
    ) NOT VALID,
    ADD CONSTRAINT clients_public_push_not_required CHECK (
        auth_method <> 'none' OR NOT require_pushed_authorization_requests
    ) NOT VALID;
