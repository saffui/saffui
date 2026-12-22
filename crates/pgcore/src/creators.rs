//! Who may create objects where the product looks names up. The owners and
//! the superusers hold the database already: anyone else is refused, by
//! `migrate` and by a node, with what takes the right away.

use tokio_postgres::Client;

use crate::{APP_ROLE, MAINTENANCE_ROLE, RELAY_ROLE, RETENTION_ROLE};

/// The roles the product works under. None is ever trusted to create, nor makes
/// its members trusted.
const WORK_ROLES: [&str; 4] = [APP_ROLE, MAINTENANCE_ROLE, RETENTION_ROLE, RELAY_ROLE];

/// From where the right to create is judged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standpoint {
    /// A node, under the role of its session.
    Node,
    /// The runner, before it writes anything: the four work roles too.
    BeforeRun,
    /// The runner, once it writes: the four roles were judged already.
    DuringRun,
}

/// Names are quoted as a statement takes them.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum UntrustedCreator {
    // A right is taken away by who granted it: anyone else's REVOKE, a
    // superuser's included, may change nothing and say nothing.
    #[error(
        "{grantee} may create objects in {place}, granted by {grantor}: run SET ROLE {grantor}; REVOKE CREATE ON {place} FROM {grantee}; RESET ROLE;"
    )]
    MayCreate {
        grantee: String,
        place: String,
        grantor: String,
    },
    #[error(
        "{role} may become {creator}, who may create objects in {place}: take that membership away"
    )]
    MayBecomeCreator {
        role: String,
        creator: String,
        place: String,
    },
    #[error("{owner} owns {object}: read docs/upgrading.md first")]
    Owns { owner: String, object: String },
    #[error(
        "public.schema_migrations is not a plain table without trigger, rule or policy: read docs/upgrading.md"
    )]
    AlteredHistory,
}

/// The first of what is refused, in the order of the ranks: PUBLIC may
/// create, a judged role may, an untrusted one may where names are looked up,
/// a judged role owns something, an untrusted one owns something where names
/// are looked up, the history is altered. `$1` are the roles judged beside the
/// session of a node, `$2` the work roles, `$3` whether the runner asks.
///
/// The runner trusts itself, and nobody by what stands in `public`. A node,
/// which does not know who migrated, trusts the owner of the function that
/// writes the audit chain, and whoever was given by name the right to write to
/// the history. The owner of the history itself is judged as anyone.
const READ_UNTRUSTED_CREATOR: &str = "\
WITH base AS (
    SELECT oid, datname, datdba, datacl FROM pg_database WHERE datname = current_database()
), space AS (
    SELECT oid, nspname, nspowner, nspacl, nspname IN ('public', 'pg_catalog') AS on_path
    FROM pg_namespace WHERE nspname = 'pg_catalog'
       OR (left(nspname::text, 3) <> 'pg_' AND nspname <> 'information_schema')
), place (named, on_path, owner, acl) AS (
    SELECT 'SCHEMA ' || quote_ident(nspname), on_path, nspowner,
           coalesce(nspacl, acldefault('n', nspowner)) FROM space
    UNION ALL SELECT 'DATABASE ' || quote_ident(datname), false, datdba,
           coalesce(datacl, acldefault('d', datdba)) FROM base
), granted AS (
    SELECT place.named, place.on_path, place.owner, held.grantee, held.grantor
    FROM place, aclexplode(place.acl) AS held
    WHERE held.privilege_type = 'CREATE'
), judged AS MATERIALIZED (
    SELECT named.rolname AS name, reached.oid
    FROM pg_roles AS named JOIN pg_roles AS reached ON pg_has_role(named.oid, reached.oid, 'MEMBER')
    WHERE (named.rolname = ANY ($1::text[]) OR (NOT $3::boolean AND named.rolname = session_user))
      -- Its one member is the owner of the database, told by its own name.
      AND reached.rolname <> 'pg_database_owner'
), owned (classid, objid, owner, home) AS (
    -- Read here: pg_shdepend names no owner that is a role of PostgreSQL itself.
    SELECT 'pg_class'::regclass, oid, relowner, relnamespace FROM pg_class
    UNION ALL SELECT 'pg_proc'::regclass, oid, proowner, pronamespace FROM pg_proc
    UNION ALL SELECT 'pg_type'::regclass, oid, typowner, typnamespace FROM pg_type
    UNION ALL SELECT 'pg_operator'::regclass, oid, oprowner, oprnamespace FROM pg_operator
    UNION ALL SELECT 'pg_opclass'::regclass, oid, opcowner, opcnamespace FROM pg_opclass
    UNION ALL SELECT 'pg_opfamily'::regclass, oid, opfowner, opfnamespace FROM pg_opfamily
    UNION ALL SELECT 'pg_collation'::regclass, oid, collowner, collnamespace FROM pg_collation
    UNION ALL SELECT 'pg_conversion'::regclass, oid, conowner, connamespace FROM pg_conversion
    UNION ALL SELECT 'pg_statistic_ext'::regclass, oid, stxowner, stxnamespace FROM pg_statistic_ext
    UNION ALL SELECT 'pg_ts_dict'::regclass, oid, dictowner, dictnamespace FROM pg_ts_dict
    UNION ALL SELECT 'pg_ts_config'::regclass, oid, cfgowner, cfgnamespace FROM pg_ts_config
    UNION ALL SELECT 'pg_extension'::regclass, oid, extowner, extnamespace FROM pg_extension
), stored AS MATERIALIZED (
    -- In the schema by its catalog, not by naming it, and by a row of pg_depend: none for an index or row type of a table, nor for anything in pg_catalog, which is pinned.
    SELECT classid, objid, owned.owner, space.on_path
    FROM space
    JOIN pg_depend AS within
      ON within.refclassid = 'pg_namespace'::regclass AND within.refobjid = space.oid
    JOIN owned USING (classid, objid) WHERE owned.home = space.oid
    UNION ALL SELECT 'pg_namespace'::regclass, oid, nspowner, on_path FROM space
    UNION ALL SELECT 'pg_database'::regclass, oid, datdba, true FROM base
), root AS (
    SELECT oid FROM pg_roles
    WHERE rolname <> ALL ($2::text[])
      AND (rolsuper OR rolname = 'pg_database_owner' OR ($3 AND rolname = current_user)
           OR oid = (SELECT nspowner FROM space WHERE nspname = 'public')
           OR oid = (SELECT proowner FROM pg_proc WHERE NOT $3
                     AND oid = to_regprocedure('public.saffui_append_audit_event(bytea)'))
           OR oid IN (SELECT held.grantee
                      FROM pg_class AS history, aclexplode(history.relacl) AS held
                      WHERE NOT $3 AND history.oid = to_regclass('public.schema_migrations')
                        AND held.privilege_type = 'INSERT' AND held.grantee <> history.relowner))
), trusted AS MATERIALIZED (
    SELECT holder.oid
    FROM (SELECT grantee FROM granted UNION SELECT owner FROM stored WHERE on_path) AS holder (oid)
    WHERE pg_get_userbyid(holder.oid) <> ALL ($2)
      AND EXISTS (SELECT FROM root WHERE pg_has_role(holder.oid, root.oid, 'MEMBER'))
), found (rank, kind, who, what, whence) AS (
    SELECT 1, 'creates', 'PUBLIC', named, quote_ident(pg_get_userbyid(grantor))
    FROM granted WHERE grantee = 0
    -- An owner is told as one, below: it gives itself back a right taken away.
    UNION ALL SELECT 2, 'creates', quote_ident(pg_get_userbyid(grantee)), named,
           quote_ident(pg_get_userbyid(grantor))
    FROM granted WHERE grantee <> owner AND grantee IN (SELECT oid FROM judged)
      AND grantee NOT IN (SELECT oid FROM trusted)
    UNION ALL SELECT 2, 'becomes', quote_ident(judged.name), named,
           quote_ident(pg_get_userbyid(grantee))
    FROM granted JOIN judged ON judged.oid = grantee
    WHERE grantee IN (SELECT oid FROM trusted)
    UNION ALL SELECT 3, 'creates', quote_ident(pg_get_userbyid(grantee)), named,
           quote_ident(pg_get_userbyid(grantor))
    FROM granted
    WHERE on_path AND grantee NOT IN (0, owner) AND grantee NOT IN (SELECT oid FROM trusted)
    UNION ALL SELECT 4, 'owns', quote_ident(pg_get_userbyid(owner)),
           (SELECT type || ' ' || identity FROM pg_identify_object(classid, objid, 0)), ''
    FROM stored WHERE owner IN (SELECT oid FROM judged)
    UNION ALL SELECT 5, 'owns', quote_ident(pg_get_userbyid(owner)),
           (SELECT type || ' ' || identity FROM pg_identify_object(classid, objid, 0)), ''
    FROM stored WHERE on_path AND owner NOT IN (SELECT oid FROM trusted)
    UNION ALL SELECT 6, 'altered', '', '', '' FROM pg_class AS history
    WHERE history.oid = to_regclass('public.schema_migrations')
      AND (history.relkind <> 'r' OR history.relispartition OR history.relrowsecurity
           OR EXISTS (SELECT FROM pg_trigger WHERE tgrelid = history.oid AND NOT tgisinternal)
           OR EXISTS (SELECT FROM pg_rewrite WHERE ev_class = history.oid)
           OR EXISTS (SELECT FROM pg_policy WHERE polrelid = history.oid))
)
SELECT kind, who, what, whence FROM found ORDER BY rank, who, what, whence LIMIT 1";

/// Reads the first creator that is not to be trusted, in a transaction of its
/// own: a client, not a transaction, so that it commits nothing else.
///
/// # Errors
///
/// Returns the driver's error when the catalog cannot be read.
pub async fn find_untrusted_creator(
    client: &Client,
    standpoint: Standpoint,
) -> Result<Option<UntrustedCreator>, tokio_postgres::Error> {
    client.batch_execute("BEGIN").await?;
    let read = find_in_transaction(client, standpoint).await;
    let ended = client
        .batch_execute(if read.is_ok() { "COMMIT" } else { "ROLLBACK" })
        .await;
    let found = read?;
    ended?;
    Ok(found)
}

/// As [`find_untrusted_creator`], in the transaction the client has open: until
/// it ends, its search path holds the catalog alone, and no query is compiled.
pub(crate) async fn find_in_transaction(
    client: &Client,
    standpoint: Standpoint,
) -> Result<Option<UntrustedCreator>, tokio_postgres::Error> {
    client
        .batch_execute("SET LOCAL search_path = pg_catalog, pg_temp; SET LOCAL jit = off")
        .await?;
    let (judged, runs): (&[&str], bool) = match standpoint {
        Standpoint::Node => (&[], false),
        Standpoint::BeforeRun => (&WORK_ROLES, true),
        Standpoint::DuringRun => (&[], true),
    };
    let row = client
        .query_opt(
            READ_UNTRUSTED_CREATOR,
            &[&judged, &WORK_ROLES.as_slice(), &runs],
        )
        .await?;
    let Some(row) = row else { return Ok(None) };
    let read = |column| row.try_get::<_, String>(column);
    let (who, what, whence) = (read(1)?, read(2)?, read(3)?);
    Ok(Some(match row.try_get(0)? {
        "creates" => UntrustedCreator::MayCreate {
            grantee: who,
            place: what,
            grantor: whence,
        },
        "becomes" => UntrustedCreator::MayBecomeCreator {
            role: who,
            creator: whence,
            place: what,
        },
        "owns" => UntrustedCreator::Owns {
            owner: who,
            object: what,
        },
        _ => UntrustedCreator::AlteredHistory,
    }))
}
