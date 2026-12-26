-- The rules of 0113, checked on every row written before them.
ALTER TABLE clients VALIDATE CONSTRAINT clients_registered_push_not_required;
ALTER TABLE clients VALIDATE CONSTRAINT clients_public_push_not_required;
