-- The types a schema of relations defines are looked for among the
-- policies of the realm, one descent of this index for each type, however
-- many policies the realm keeps. It is built in this transaction: reads go
-- on, while writes of policies wait for the commit, five seconds at most for
-- each lock. The purge of clients whose registration ended waits too, ten
-- seconds at most. The migration waits five seconds at most for its lock. On
-- a test machine it took about 50 to 150 ms for each 100,000 policies, more
-- when the table is not in memory.
CREATE INDEX authz_policies_by_type ON authz_policies (tenant_id, realm_id, resource_type);
