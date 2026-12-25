//! Whether the role of a link that works across tenants may do what its work
//! takes, and nothing else. Under a role row security binds, every statement
//! of such a work finds nothing and reports a success. Under a role that may
//! do more, a flaw of that work could do more too.

use tokio_postgres::Client;

/// The rights a work takes, in the schema of the product: whole on a table,
/// as (table, privilege), or on a column of one, as (table, column, privilege).
pub(crate) struct WorkRights {
    pub(crate) tables: &'static [(&'static str, &'static str)],
    pub(crate) columns: &'static [(&'static str, &'static str, &'static str)],
}

/// Whether the role of the session bypasses row security, reaches the
/// schema, holds each right named, and holds no other attribute, membership
/// or right. A membership is refused whatever it is: a role that belongs to
/// none inherits nothing and can become no other. Grants are read as
/// written, to the role or to all: a right not named, or one it may grant
/// on, is a right more. And what the cluster keeps of the role is read
/// whole: it owns nothing, in any database, for an owner gives itself back
/// what is taken from it; and nothing of this one was granted to it but
/// tables named, the schema and the database, be it a function of the
/// catalog, a parameter, a foreign server or what is to be created. It does
/// not see what is granted to all on anything but a table, a column or a
/// function that runs as its owner, what is granted in or on another
/// database, nor who is a member of the role.
const READ_FITNESS: &str = "
    WITH named AS (
        SELECT * FROM unnest($1::text[], $2::text[]) AS held(relation, privilege)
    ), named_column AS (
        SELECT * FROM unnest($3::text[], $4::text[], $5::text[])
            AS held(relation, attribute, privilege)
    )
    SELECT role.rolname::text,
           role.rolbypassrls
       AND has_schema_privilege(role.oid, 'public', 'USAGE')
       AND (SELECT count(*) FROM named
            JOIN pg_class AS class ON class.relname = named.relation
            JOIN pg_namespace AS space ON space.oid = class.relnamespace
            WHERE space.nspname = 'public'
              AND has_table_privilege(role.oid, class.oid, named.privilege))
           = (SELECT count(*) FROM named)
       AND (SELECT count(*) FROM named_column
            JOIN pg_class AS class ON class.relname = named_column.relation
            JOIN pg_namespace AS space ON space.oid = class.relnamespace
            JOIN pg_attribute AS attribute ON attribute.attrelid = class.oid
                AND attribute.attname = named_column.attribute AND NOT attribute.attisdropped
            WHERE space.nspname = 'public'
              AND has_column_privilege(
                  role.oid, class.oid, attribute.attnum, named_column.privilege))
           = (SELECT count(*) FROM named_column)
       AND NOT (role.rolsuper OR role.rolcreaterole OR role.rolcreatedb OR role.rolreplication)
       AND session_user = current_user
       AND NOT EXISTS (SELECT 1 FROM pg_auth_members AS held WHERE held.member = role.oid)
       AND NOT EXISTS (
           SELECT 1 FROM pg_class AS class
           JOIN pg_namespace AS space ON space.oid = class.relnamespace
           CROSS JOIN LATERAL aclexplode(coalesce(class.relacl, acldefault(
               CASE class.relkind WHEN 'S' THEN 's'::\"char\" ELSE 'r'::\"char\" END,
               class.relowner))) AS granted
           WHERE space.nspname NOT IN ('pg_catalog', 'information_schema')
             AND space.nspname NOT LIKE 'pg\\_toast%'
             AND NOT pg_is_other_temp_schema(space.oid)
             AND class.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
             AND granted.grantee IN (role.oid, 0::oid)
             AND (granted.is_grantable OR space.nspname <> 'public'
                  OR NOT EXISTS (SELECT 1 FROM named
                                 WHERE named.relation = class.relname
                                   AND named.privilege = granted.privilege_type)))
       AND NOT EXISTS (
           SELECT 1 FROM pg_attribute AS attribute
           JOIN pg_class AS class ON class.oid = attribute.attrelid
           JOIN pg_namespace AS space ON space.oid = class.relnamespace
           CROSS JOIN LATERAL aclexplode(attribute.attacl) AS granted
           WHERE space.nspname NOT IN ('pg_catalog', 'information_schema')
             AND NOT pg_is_other_temp_schema(space.oid)
             AND granted.grantee IN (role.oid, 0::oid)
             AND (granted.is_grantable OR space.nspname <> 'public'
                  OR NOT EXISTS (SELECT 1 FROM named_column
                                 WHERE named_column.relation = class.relname
                                   AND named_column.attribute = attribute.attname
                                   AND named_column.privilege = granted.privilege_type)))
       AND NOT EXISTS (
           SELECT 1 FROM pg_shdepend AS kept
           WHERE kept.refclassid = 'pg_authid'::regclass AND kept.refobjid = role.oid
             AND (kept.deptype = 'o' OR (
                 kept.deptype = 'a'
                 AND kept.dbid IN (0, (SELECT base.oid FROM pg_database AS base
                                       WHERE base.datname = current_database()))
                 AND kept.classid <> 'pg_database'::regclass
                 AND NOT (kept.classid = 'pg_namespace'::regclass
                          AND kept.objid = 'public'::regnamespace)
                 AND NOT (kept.classid = 'pg_class'::regclass AND EXISTS (
                     SELECT 1 FROM pg_class AS class
                     WHERE class.oid = kept.objid
                       AND class.relnamespace = 'public'::regnamespace
                       AND (class.relname IN (SELECT named.relation FROM named)
                            OR class.relname IN (SELECT named_column.relation
                                                 FROM named_column))))
                 AND NOT pg_is_other_temp_schema(coalesce(
                     (SELECT class.relnamespace FROM pg_class AS class
                      WHERE kept.classid = 'pg_class'::regclass AND class.oid = kept.objid),
                     (SELECT proc.pronamespace FROM pg_proc AS proc
                      WHERE kept.classid = 'pg_proc'::regclass AND proc.oid = kept.objid),
                     (SELECT kind.typnamespace FROM pg_type AS kind
                      WHERE kept.classid = 'pg_type'::regclass AND kind.oid = kept.objid),
                     0))
                 AND NOT (kept.classid IN ('pg_largeobject'::regclass, 'pg_default_acl'::regclass,
                                           'pg_type'::regclass, 'pg_proc'::regclass)
                          AND EXISTS (
                     SELECT 1 FROM pg_shdepend AS owned
                     WHERE owned.dbid = kept.dbid AND owned.classid = kept.classid
                       AND owned.objid = kept.objid AND owned.deptype = 'o'
                       AND NOT EXISTS (
                           SELECT 1 FROM pg_roles AS trusted
                           WHERE (trusted.rolsuper OR trusted.rolbypassrls
                                  OR trusted.oid IN (SELECT base.datdba FROM pg_database AS base
                                                     WHERE base.datname = current_database())
                                  OR trusted.oid IN (SELECT class.relowner FROM pg_class AS class
                                                     WHERE class.relnamespace = 'public'::regnamespace))
                             AND pg_has_role(owned.refobjid, trusted.oid, 'MEMBER')))))))
       AND NOT has_database_privilege(role.oid, current_database(), 'CREATE')
       AND NOT EXISTS (
           SELECT 1 FROM pg_namespace AS space
           WHERE space.nspname NOT LIKE 'pg\\_%' AND space.nspname <> 'information_schema'
             AND has_schema_privilege(role.oid, space.oid, 'CREATE'))
       AND NOT EXISTS (
           SELECT 1 FROM pg_proc AS proc
           JOIN pg_namespace AS space ON space.oid = proc.pronamespace
           WHERE proc.prosecdef AND space.nspname NOT IN ('pg_catalog', 'information_schema')
             AND NOT pg_is_other_temp_schema(space.oid)
             AND has_function_privilege(role.oid, proc.oid, 'EXECUTE'))
    FROM pg_roles AS role
    WHERE role.rolname = current_user";

/// Reads the name of the role of the session and whether it fits the rights
/// named, in a transaction of its own whose search path holds the catalog
/// alone: nothing a role created can stand in for what the check reads.
pub(crate) async fn read_fitness(
    client: &mut Client,
    rights: &WorkRights,
) -> Result<(String, bool), tokio_postgres::Error> {
    let (tables, privileges): (Vec<&str>, Vec<&str>) = rights.tables.iter().copied().unzip();
    let of_columns: Vec<&str> = rights.columns.iter().map(|named| named.0).collect();
    let columns: Vec<&str> = rights.columns.iter().map(|named| named.1).collect();
    let column_privileges: Vec<&str> = rights.columns.iter().map(|named| named.2).collect();
    let transaction = client.transaction().await?;
    transaction
        .batch_execute("SET LOCAL search_path = pg_catalog")
        .await?;
    let row = transaction
        .query_one(
            READ_FITNESS,
            &[
                &tables,
                &privileges,
                &of_columns,
                &columns,
                &column_privileges,
            ],
        )
        .await?;
    transaction.commit().await?;
    Ok((row.try_get(0)?, row.try_get(1)?))
}
