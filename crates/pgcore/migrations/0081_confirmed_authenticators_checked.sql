-- The applications kept before the rule are checked under a lock that blocks
-- no write: the migration before removed every one left unconfirmed.
ALTER TABLE totp_authenticators VALIDATE CONSTRAINT totp_authenticators_confirmed;
