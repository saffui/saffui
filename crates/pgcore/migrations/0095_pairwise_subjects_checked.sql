-- The rules of the pairwise subjects, checked on the clients written before
-- them, under a lock that lets each read and write of a client go on.
ALTER TABLE clients VALIDATE CONSTRAINT clients_subject_sector_named;
ALTER TABLE clients VALIDATE CONSTRAINT clients_sector_identifier_uri_bounded;
