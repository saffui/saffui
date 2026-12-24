//! The policies of the clients that guard resources, in constant SQL.

use async_trait::async_trait;
use saffui_core::authz::policy::{Combine, Effect, Policy};
use saffui_core::authz::store::PolicyStore;
use saffui_core::ports::storage::StorageError;
use tokio_postgres::Row;
use uuid::Uuid;

use crate::work::PgUnitOfWork;

const LIST_APPLICABLE_POLICIES: &str = "\
SELECT policy_id, client_id, name, resource_type, action, effect, combine,
       conditions, created_at
FROM authz_policies
WHERE tenant_id = $1 AND realm_id = $2 AND client_id = $3
  AND resource_type = $4 AND action = $5
ORDER BY name";

/// Whether a policy guards one of the types: one descent of
/// `authz_policies_by_type` for each, stopped at its first entry. A range of
/// one type, read in its order, keeps the descent: an equality alone may be
/// planned as a read of the realm, when the statistics expect many policies.
const HAS_POLICY_FOR_TYPES: &str = "\
SELECT EXISTS (
    SELECT 1 FROM unnest($3::text[]) AS wanted (kind)
    CROSS JOIN LATERAL (
        SELECT 1 FROM authz_policies
        WHERE tenant_id = $1 AND realm_id = $2
          AND resource_type >= wanted.kind AND resource_type <= wanted.kind
        ORDER BY resource_type
        LIMIT 1
    ) AS found
)";

/// The condition is built once, by a subquery: the functions that build
/// it are stable, and in the filter they would run for each policy.
const IS_NAMED_BY_POLICY: &str = "\
SELECT EXISTS (
    SELECT 1 FROM authz_policies
    WHERE tenant_id = $1 AND realm_id = $2
      AND conditions @> (SELECT jsonb_build_array(jsonb_build_object($3::text, $4::text)))
)";

/// Reads a policy from a row. An effect or a combination the table admits
/// but this version does not know is a failure, never a guess.
fn read_policy_row(row: &Row) -> Result<Policy, StorageError> {
    let effect: String = row.get(5);
    let combine: String = row.get(6);
    Ok(Policy {
        id: row.get(0),
        client_id: row.get(1),
        name: row.get(2),
        resource_type: row.get(3),
        action: row.get(4),
        effect: Effect::parse(&effect).ok_or(StorageError::Failed)?,
        combine: Combine::parse(&combine).ok_or(StorageError::Failed)?,
        conditions: row.try_get(7).map_err(|_| StorageError::Failed)?,
        created_at: row.get(8),
    })
}

#[async_trait]
impl PolicyStore for PgUnitOfWork {
    async fn insert_policy(&mut self, policy: &Policy) -> Result<bool, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let (effect, combine) = (policy.effect.name(), policy.combine.name());
        // A name the client holds already writes nothing.
        let written = self
            .execute_raw(
                "INSERT INTO authz_policies (tenant_id, realm_id, policy_id, client_id, name,
                     resource_type, action, effect, combine, conditions, created_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
                 ON CONFLICT ON CONSTRAINT authz_policies_name_taken DO NOTHING",
                &[
                    &tenant,
                    &realm,
                    &policy.id,
                    &policy.client_id,
                    &policy.name,
                    &policy.resource_type,
                    &policy.action,
                    &effect,
                    &combine,
                    &policy.conditions,
                    &policy.created_at,
                ],
            )
            .await?;
        Ok(written == 1)
    }

    async fn list_policies(&mut self, client_id: &str) -> Result<Vec<Policy>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        // A name is unique for a client: the order is total.
        let rows = self
            .read_raw(
                "SELECT policy_id, client_id, name, resource_type, action, effect, combine,
                        conditions, created_at
                 FROM authz_policies
                 WHERE tenant_id = $1 AND realm_id = $2 AND client_id = $3
                 ORDER BY name",
                &[&tenant, &realm, &client_id],
            )
            .await?;
        rows.iter().map(read_policy_row).collect()
    }

    async fn list_applicable_policies(
        &mut self,
        client_id: &str,
        resource_type: &str,
        action: &str,
    ) -> Result<Vec<Policy>, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let rows = self
            .read_raw(
                LIST_APPLICABLE_POLICIES,
                &[&tenant, &realm, &client_id, &resource_type, &action],
            )
            .await?;
        rows.iter().map(read_policy_row).collect()
    }

    async fn count_policies(&mut self, client_id: &str, most: u32) -> Result<u64, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let most = i64::from(most);
        let rows = self
            .read_raw(
                "SELECT count(*) FROM (
                     SELECT 1 FROM authz_policies
                     WHERE tenant_id = $1 AND realm_id = $2 AND client_id = $3
                     LIMIT $4
                 ) counted",
                &[&tenant, &realm, &client_id, &most],
            )
            .await?;
        let kept: i64 = rows.first().ok_or(StorageError::Failed)?.get(0);
        u64::try_from(kept).map_err(|_| StorageError::Failed)
    }

    async fn delete_policy(&mut self, client_id: &str, id: Uuid) -> Result<bool, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let removed = self
            .execute_raw(
                "DELETE FROM authz_policies
                 WHERE tenant_id = $1 AND realm_id = $2 AND client_id = $3 AND policy_id = $4",
                &[&tenant, &realm, &client_id, &id],
            )
            .await?;
        Ok(removed == 1)
    }

    async fn lock_definitions(&mut self) -> Result<(), StorageError> {
        let (tenant, realm) = self.scope_keys();
        let taken = self
            .read_raw(
                "SELECT 1 FROM authz_definitions WHERE tenant_id = $1 AND realm_id = $2 FOR UPDATE",
                &[&tenant, &realm],
            )
            .await?;
        // The row is made with the realm: a realm without it is refused, never
        // let through unlocked.
        if taken.len() == 1 {
            Ok(())
        } else {
            tracing::error!("a realm has no row of the definitions of its authorization");
            Err(StorageError::Failed)
        }
    }

    async fn has_policy_for_types(&mut self, types: &[String]) -> Result<bool, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let rows = self
            .read_raw(HAS_POLICY_FOR_TYPES, &[&tenant, &realm, &types])
            .await?;
        rows.first()
            .map(|row| row.get(0))
            .ok_or(StorageError::Failed)
    }

    async fn is_named_by_policy(
        &mut self,
        condition: &str,
        id: Uuid,
    ) -> Result<bool, StorageError> {
        let (tenant, realm) = self.scope_keys();
        let id = id.to_string();
        // A condition is one member of the array of its policy: containment
        // finds it, whatever the other conditions are.
        let rows = self
            .read_raw(IS_NAMED_BY_POLICY, &[&tenant, &realm, &condition, &id])
            .await?;
        rows.first()
            .map(|row| row.get(0))
            .ok_or(StorageError::Failed)
    }
}

#[cfg(test)]
mod tests {
    use pgcore::APP_ROLE;
    use pgcore::migrate::EMBEDDED;
    use pgcore::testkit::TestDatabase;
    use serde_json::Value;
    use tokio_postgres::Client;

    use super::{HAS_POLICY_FOR_TYPES, IS_NAMED_BY_POLICY, LIST_APPLICABLE_POLICIES};

    const TENANT: &str = "00000000-0000-4000-8000-000000000001";
    const REALM: &str = "00000000-0000-4000-9000-000000000001";

    /// Each type is looked for alone, in the order of the index, and stops at
    /// its first policy: no plan is trusted with it, as one without the limit
    /// or the order plans the same on a small table.
    #[test]
    fn each_type_of_a_schema_is_looked_for_alone_and_stops_at_its_first_policy() {
        let words: Vec<&str> = HAS_POLICY_FOR_TYPES.split_whitespace().collect();
        let statement = words.join(" ");
        let pinned = concat!(
            "WHERE tenant_id = $1 AND realm_id = $2 AND resource_type >= wanted.kind ",
            "AND resource_type <= wanted.kind ORDER BY resource_type LIMIT 1 ) AS found",
        );
        assert!(statement.contains(pinned), "{statement}");
    }

    /// Every node of a plan, its own first. Neither the rows of a node are
    /// read, which Postgres 18 writes with decimals, nor its parameters.
    fn list_nodes<'a>(plan: &'a Value, nodes: &mut Vec<&'a Value>) {
        nodes.push(plan);
        for child in plan["Plans"].as_array().into_iter().flatten() {
            list_nodes(child, nodes);
        }
    }

    fn is_scan(node: &Value) -> bool {
        says_each_word(node, "Node Type", "Scan")
    }

    fn list_scans(plan: &Value) -> Vec<&Value> {
        let mut nodes = Vec::new();
        list_nodes(plan, &mut nodes);
        nodes.retain(|node| is_scan(node) && node["Relation Name"] == "authz_policies");
        nodes
    }

    /// Whether a member of a node says each of `words`, separated by commas.
    fn says_each_word(node: &Value, member: &str, words: &str) -> bool {
        let said = node[member].as_str().unwrap_or_default();
        words.split(',').all(|word| said.contains(word))
    }

    /// What keeps a plan from one descent of the index of types for each of
    /// `types`, a few pages each: nothing when it holds.
    fn judge_descents(plan: &Value, types: u64) -> Vec<String> {
        let scans = list_scans(plan);
        let mut faults = Vec::new();
        if scans.is_empty() {
            faults.push("no scan of the policies".to_owned());
        }
        for scan in scans {
            let count = |member: &str| scan[member].as_u64().unwrap_or_default();
            let loops = count("Actual Loops");
            let pages = count("Shared Hit Blocks") + count("Shared Read Blocks");
            if scan["Index Name"] != "authz_policies_by_type"
                || loops != types
                || pages > 4 * loops
                || !says_each_word(scan, "Index Cond", "tenant_id,realm_id,resource_type")
                || says_each_word(scan, "Filter", "resource_type")
            {
                faults.push(scan.to_string());
            }
        }
        faults
    }

    /// The plan of a prepared statement executed under the scope, in a
    /// transaction of its own, rolled back.
    async fn explain_execution(app: &Client, mode: &str, executed: &str) -> Value {
        app.batch_execute(&format!(
            "BEGIN;
             SELECT set_config('saffui.tenant', '{TENANT}', true),
                    set_config('saffui.realm', '{REALM}', true);
             SET LOCAL plan_cache_mode = {mode}"
        ))
        .await
        .expect("a scope");
        let explained = format!("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) EXECUTE {executed}");
        let rows = app.query(&explained, &[]).await;
        app.batch_execute("ROLLBACK").await.expect("a rollback");
        let plan: Value = rows.expect("a plan")[0].get(0);
        plan[0]["Plan"].clone()
    }

    /// One realm of 3,200 policies, analyzed and never vacuumed. Whether one
    /// guards any of 200 types reads one descent of the index of types for
    /// each, a few pages each; a decision reads by its own index; the
    /// condition a removal looks for is built once. Planned for any values,
    /// then for those given. Without the index, the same judgment of the
    /// descents fails.
    #[tokio::test]
    #[expect(clippy::too_many_lines, reason = "one scenario, top to bottom")]
    async fn the_reads_of_policies_keep_their_plans_however_many_policies_the_realm_keeps() {
        let database = TestDatabase::create(EMBEDDED).await;
        let owner = database
            .plan("saffui_owner")
            .connect_directly()
            .await
            .expect("a connection");
        // Row security, forced, lets the owner write a realm under its scope.
        owner
            .batch_execute(&format!(
                r"BEGIN;
                 ALTER TABLE authz_policies SET (autovacuum_enabled = off);
                 SELECT set_config('saffui.tenant', '{TENANT}', true),
                        set_config('saffui.realm', '{REALM}', true);
                 INSERT INTO tenants VALUES ('{TENANT}', 'tenant-1', now());
                 INSERT INTO realms VALUES ('{TENANT}', '{REALM}', 'realm-1', true, now());
                 INSERT INTO clients (tenant_id, realm_id, client_row_id, client_id, name,
                     secret_digest, allows_client_credentials, scopes, enabled, created_at,
                     allows_authorization_code, redirect_uris, post_logout_redirect_uris,
                     requires_consent, auth_method, self_registered)
                 SELECT '{TENANT}', '{REALM}', gen_random_uuid(), 'guard-' || n, 'guard ' || n,
                        '\x00', true, '{{}}', true, now(), false, '{{}}', '{{}}', false,
                        'client_secret_basic', false
                 FROM generate_series(1, 16) n;
                 INSERT INTO authz_policies (tenant_id, realm_id, policy_id, client_id,
                     name, resource_type, action, effect, combine, conditions, created_at)
                 SELECT '{TENANT}', '{REALM}', gen_random_uuid(), 'guard-' || c, 'policy-' || n,
                        'type-' || (n % 24), 'action-' || (n % 11), 'permit', 'all',
                        jsonb_build_array(jsonb_build_object('role', gen_random_uuid()),
                            jsonb_build_object('group', gen_random_uuid())), now()
                 FROM generate_series(1, 16) c, generate_series(1, 200) n;
                 COMMIT;
                 ANALYZE authz_policies;"
            ))
            .await
            .expect("a realm of policies");
        let visible = "SELECT relallvisible FROM pg_class
             WHERE oid = 'public.authz_policies'::regclass";
        let visible: i32 = owner.query_one(visible, &[]).await.expect("a count").get(0);
        assert_eq!(visible, 0, "the table under test was vacuumed");
        let app = database
            .plan(APP_ROLE)
            .connect_directly()
            .await
            .expect("a connection");
        let indexed = "SELECT 1 FROM pg_indexes
             WHERE tablename = 'authz_policies' AND indexname = 'authz_policies_by_type'";
        let indexed = app.query(indexed, &[]).await.expect("the indexes");
        assert_eq!(indexed.len(), 1, "the index under test is missing");
        // Without types, as the store prepares them: a parameter a statement
        // stops comparing has none, and is refused here.
        app.batch_execute(&format!(
            "PREPARE probe AS {HAS_POLICY_FOR_TYPES};
             PREPARE named AS {IS_NAMED_BY_POLICY};
             PREPARE served AS {LIST_APPLICABLE_POLICIES}"
        ))
        .await
        .expect("the statements, prepared without types");

        let kinds: Vec<String> = (0..200).map(|kind| format!("k{kind:05}")).collect();
        let probe = format!("probe ('{TENANT}', '{REALM}', '{{{}}}')", kinds.join(","));
        let modes = ["force_generic_plan", "force_custom_plan"];
        for mode in modes {
            let served = format!("served ('{TENANT}', '{REALM}', 'guard-1', 'type-3', 'action-3')");
            let served = explain_execution(&app, mode, &served).await;
            let scans = list_scans(&served);
            let keys = "tenant_id,realm_id,client_id,resource_type,action";
            let read = |scan: &&Value| {
                scan["Index Name"] == "authz_policies_applicable"
                    && says_each_word(scan, "Index Cond", keys)
            };
            assert!(
                !scans.is_empty() && scans.iter().all(read),
                "a decision reads by its own index, {mode}: {scans:?}"
            );

            let named = format!("named ('{TENANT}', '{REALM}', 'role', '{TENANT}')");
            let named = explain_execution(&app, mode, &named).await;
            let scans = list_scans(&named);
            let said = |text: &str| {
                scans.iter().any(|scan| {
                    says_each_word(scan, "Filter", text) || says_each_word(scan, "Index Cond", text)
                })
            };
            assert!(
                said("conditions @>") && !said("jsonb_build_"),
                "{mode}: {scans:?}"
            );
            let mut nodes = Vec::new();
            list_nodes(&named, &mut nodes);
            let built_once = nodes.iter().any(|node| {
                let mut inner = Vec::new();
                list_nodes(node, &mut inner);
                node["Parent Relationship"] == "InitPlan" && !inner.into_iter().any(is_scan)
            });
            assert!(built_once, "the condition is built once, {mode}: {named}");

            let faults = judge_descents(&explain_execution(&app, mode, &probe).await, 200);
            assert!(faults.is_empty(), "{mode}: {faults:?}");
        }

        // Every plan ended in a rollback: one left open would hold the drop
        // back, five seconds at most.
        owner
            .batch_execute("SET lock_timeout = '5s'; DROP INDEX authz_policies_by_type")
            .await
            .expect("the index taken away");
        for mode in modes {
            let faults = judge_descents(&explain_execution(&app, mode, &probe).await, 200);
            assert!(!faults.is_empty(), "held without the index, {mode}");
        }
    }
}
