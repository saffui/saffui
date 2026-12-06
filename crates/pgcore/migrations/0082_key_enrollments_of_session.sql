-- The challenge a key answers waits in the session that began its
-- enrollment, five minutes at most, and a later start in that session
-- replaces it. A ceremony begun before the upgrade goes, and is begun again.
-- The table takes another name: a statement that names the table of the
-- version before fails, and each session keeps the challenge it began.
-- No key leads to the session: a migration blocks writes to one table that
-- serves at most, and a key from this one, which serves, would hold the
-- sessions as well. Retention removes a challenge once it expired, and what
-- finishes it reads its session active first.
TRUNCATE security_key_enrollments;
ALTER TABLE security_key_enrollments RENAME TO key_enrollments;
ALTER TABLE key_enrollments
    ADD COLUMN session_id uuid NOT NULL,
    DROP CONSTRAINT security_key_enrollments_pkey,
    ADD PRIMARY KEY (tenant_id, realm_id, session_id);
-- What leads to the person was indexed by the primary key just dropped: it
-- has an index of its own, made at once on the table emptied above.
CREATE INDEX key_enrollments_by_person ON key_enrollments (tenant_id, realm_id, person_id);
