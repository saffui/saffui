-- The clients written before the rule of their back-channel are checked
-- under a lock that blocks no write.
ALTER TABLE clients VALIDATE CONSTRAINT clients_backchannel_for_applications;
