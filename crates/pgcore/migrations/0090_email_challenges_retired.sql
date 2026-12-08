-- The codes of the version before go: a code asked for before the upgrade is
-- asked for again, and its message, if it still leaves, proves nothing.
-- Every right on their table is taken back, from the role that serves and
-- from retention among the others: on a node of the version before, sending
-- a code, confirming one and retention fail until the node is replaced. The
-- table stays, empty: removing it would hold the people as well.
-- Emptied and taken back in one migration, unlike 0085: the table is held
-- whole from the first statement to the commit, after every transaction that
-- started before, and once it commits no statement on it succeeds. No other
-- table is held; on 1 000 codes the hold took 3 ms at most in four runs.
-- In this order: saffui migrate, then every node.
TRUNCATE email_challenges;
REVOKE ALL ON email_challenges
    FROM PUBLIC, saffui_app, saffui_maintenance, saffui_retention, saffui_relay;
