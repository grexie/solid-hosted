//! Cost-controlled Amazon DynamoDB subscription-tier bucket provider implementing
//! open-source `solid_db::DbProvider`, plus control-plane tenant & usage ledger persistence.
//!
//! Each subscription tier maps to a bounded DynamoDB bucket table (`solid-bucket-starter`,
//! `solid-bucket-builder`, `solid-bucket-pro`) configured with hard `OnDemandThroughput`
//! ceilings. Paired with per-tenant `GuardedDb` RCU/WCU token buckets, no single tenant
//! can exhaust the shared table headroom or generate an unbounded AWS bill.

use anyhow::{Context, Result};
use async_trait::async_trait;
use aws_sdk_dynamodb::operation::put_item::PutItemError;
use aws_sdk_dynamodb::types::{AttributeValue, Delete, Put, ReturnValue, TransactWriteItem, Update};
use aws_sdk_dynamodb::Client as DynamoClient;
use solid_db::{
    DbError, DbProvider, DbResult, Item, KeyValue, QueryPageRequest, QueryPageResult, QueryRequest,
    QueryResult, WriteOp,
};
use solid_hosted_common::{
    allow_unsealed_secrets_dev, now_epoch_s, AccountRecord, AccountStore, BillingError,
    BillingMode, CustomHostnameRecord, EnvVarEntry, McpTokenRecord, OrgAuditEvent, OrgUser,
    OverageDebitor, PackageSlotRecord, PackageTier, PasskeyCredential, PasskeyInvite,
    SecretsCipher, SessionRecord, SlotStatus, StackRecord, TenantRecord, TrialClaimRecord,
    UsageDelta, MICROCENTS_PER_USD,
};
use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

const STORAGE_CACHE_TTL: Duration = Duration::from_secs(10);
const STORAGE_CACHE_MAX_ENTRIES: usize = 4096;

/// Inverted GSI (`HASH = sk`, `RANGE = pk`, `ProjectionType = ALL`) on `solid-hosted-control`.
/// Every control-plane entity already stores its entity kind in `sk` (`META`, `METER`, `STACK`,
/// `CUSTOM_HOST`, `ACCOUNT`, `USER`, `INVITE`, `CRED`, `MCPTOKEN`, `SESSION`), so querying this
/// GSI reads ONLY items of that type and skips `USAGE#`, `DOMAIN#`, `STRIPE_EVENT#`, etc.
pub const SK_PK_INDEX_NAME: &str = "sk-pk-index";
/// Singleton version-counter item polled by `solid-daemon` and `solid-vnet` background sync loops.
pub const CONTROL_VERSION_PK: &str = "CONTROL#VERSION";
pub const CONTROL_VERSION_SK: &str = "VERSION";
/// Sort key for dedicated tiny per-organisation prepaid balance items (`pk = "BALANCE#<account_id>"`,
/// `sk = "BALANCE"`). Isolating mutable overage debits from large `ACCOUNT#` records reduces
/// per-debit DynamoDB throughput from ~40 RCU + 320 WCU to 0 RCU + 2 WCU.
pub const BALANCE_SK: &str = "BALANCE";
/// Retention TTL for append-only `USAGE#<tenant_id>` ledger rows (7 days).
pub const USAGE_DELTA_TTL_SECS: u64 = 7 * 24 * 60 * 60;
/// Sliding retention TTL for `METER#<tenant_id>` cumulative rows (90 days, refreshed on updates).
pub const METER_IDLE_TTL_SECS: u64 = 90 * 24 * 60 * 60;
/// Retention TTL for `WS_MESH#PEERS` replica heartbeat rows (5 minutes; refreshed every 10s).
pub const WS_MESH_PEER_TTL_SECS: u64 = 5 * 60;
/// Fallback TTL for `SESSION#` rows if `expires_at_epoch_s` was unset (30 days).
pub const DEFAULT_SESSION_TTL_SECS: u64 = 30 * 24 * 60 * 60;
/// Fallback TTL for `MCPTOKEN#` rows if `expires_at_epoch_s` was unset (90 days).
pub const DEFAULT_MCP_TOKEN_TTL_SECS: u64 = 90 * 24 * 60 * 60;
/// Short retention TTL for revoked `MCPTOKEN#` rows (24 hours).
pub const REVOKED_MCP_TOKEN_TTL_SECS: u64 = 24 * 60 * 60;
/// Backoff before re-probing `sk-pk-index` if a rolling deploy started before CFN finished creating it.
const GSI_UNAVAILABLE_RETRY_SECS: u64 = 60;

/// Monotonic per-category revision counters stored in a single `CONTROL#VERSION` item.
/// Background sync loops issue a single eventually-consistent `GetItem` (~0.5 RCU) and
/// reload ONLY the categories whose revision changed since the previous sync.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ControlPlaneVersion {
    pub version: u64,
    pub tenants: u64,
    pub meters: u64,
    pub stacks: u64,
    pub custom_hostnames: u64,
    pub accounts: u64,
}

/// Specifies which `CONTROL#VERSION` category counters a control-plane mutation should bump.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ControlVersionBump {
    pub tenants: bool,
    pub meters: bool,
    pub stacks: bool,
    pub custom_hostnames: bool,
    pub accounts: bool,
}

impl ControlVersionBump {
    pub fn any(self) -> bool {
        self.tenants || self.meters || self.stacks || self.custom_hostnames || self.accounts
    }

    pub fn merge(&mut self, other: Self) {
        self.tenants |= other.tenants;
        self.meters |= other.meters;
        self.stacks |= other.stacks;
        self.custom_hostnames |= other.custom_hostnames;
        self.accounts |= other.accounts;
    }

    pub const fn tenants() -> Self {
        Self {
            tenants: true,
            meters: false,
            stacks: false,
            custom_hostnames: false,
            accounts: false,
        }
    }

    pub const fn meters() -> Self {
        Self {
            tenants: false,
            meters: true,
            stacks: false,
            custom_hostnames: false,
            accounts: false,
        }
    }

    pub const fn stacks() -> Self {
        Self {
            tenants: false,
            meters: false,
            stacks: true,
            custom_hostnames: false,
            accounts: false,
        }
    }

    pub const fn custom_hostnames() -> Self {
        Self {
            tenants: false,
            meters: false,
            stacks: false,
            custom_hostnames: true,
            accounts: false,
        }
    }

    pub const fn accounts() -> Self {
        Self {
            tenants: false,
            meters: false,
            stacks: false,
            custom_hostnames: false,
            accounts: true,
        }
    }
}

fn is_conditional_check_failed<E: std::fmt::Debug>(err: &E) -> bool {
    let dbg = format!("{err:?}");
    dbg.contains("ConditionalCheckFailed") || dbg.contains("TransactionCanceledException")
}

/// Jittered exponential backoff (5 ms..=120 ms) between DynamoDB CAS retry attempts
/// so concurrent burst writes spread cleanly instead of colliding synchronously.
async fn cas_backoff_sleep(attempt: usize) {
    let max_ms = 5u64.saturating_mul(1u64 << attempt.min(5)).min(120);
    let mut rnd = [0u8; 2];
    let _ = getrandom::getrandom(&mut rnd);
    let span = max_ms.saturating_sub(5).max(1);
    let jitter = (u16::from_le_bytes(rnd) as u64) % span;
    let delay_ms = 5u64.saturating_add(jitter).min(120);
    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
}

fn is_gsi_unavailable_error<E: std::fmt::Debug>(err: &E) -> bool {
    let lower = format!("{err:?}").to_ascii_lowercase();
    (lower.contains("validationexception")
        && (lower.contains("index") || lower.contains("backfilling")))
        || (lower.contains("resourcenotfoundexception") && lower.contains("index"))
        || (lower.contains("accessdeniedexception") && lower.contains("index"))
}

fn parse_u64_attr(row: &HashMap<String, AttributeValue>, name: &str) -> u64 {
    row.get(name)
        .and_then(|v| v.as_n().ok())
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
}

/// Outcome of an atomic cross-replica Stripe webhook credit transaction (`SOLID-013`).
#[derive(Debug, Clone)]
pub enum StripeApplyOutcome {
    /// Event was newly claimed AND the account balance/slots were atomically updated in DynamoDB.
    Applied(AccountRecord),
    /// Event was already claimed on this or another replica; no balance change applied.
    Duplicate,
    /// Target account record does not exist in DynamoDB (event was NOT claimed so retries stay safe).
    AccountNotFound,
}

/// Implements open-source `solid_db::DbProvider` against a shared, throughput-capped
/// Amazon DynamoDB bucket table using tenant-scoped composite partition keys:
/// `bucket_pk = "<scoped_table>#<pk>"`, `bucket_sk = "<sk>"` (or `"_"` when `sk` is None).
///
/// Tracks exact per-tenant stored byte totals incrementally in O(1) via an atomic
/// `STORAGE#<tenant_prefix>` counter item (using `ReturnValues::AllOld` on mutations so
/// overwrites and deletes compute exact net byte deltas without ever running a table Scan).
#[derive(Clone)]
pub struct DynamoDbBucketProvider {
    client: DynamoClient,
    bucket_table_name: String,
    storage_cache: Arc<RwLock<HashMap<String, (u64, Instant)>>>,
}

impl DynamoDbBucketProvider {
    pub fn new(client: DynamoClient, bucket_table_name: impl Into<String>) -> Self {
        Self {
            client,
            bucket_table_name: bucket_table_name.into(),
            storage_cache: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    fn tenant_prefix_from_scoped(scoped_table: &str) -> String {
        match scoped_table.split_once("::_::") {
            Some((prefix, _)) => format!("{prefix}::_::"),
            None => scoped_table.to_string(),
        }
    }

    fn storage_counter_pk(table_prefix: &str) -> String {
        format!("STORAGE#{table_prefix}")
    }

    async fn load_storage_bytes(&self, table_prefix: &str) -> DbResult<u64> {
        let now = Instant::now();
        if let Some(&(cached, expires_at)) = self.storage_cache.read().unwrap().get(table_prefix) {
            if now < expires_at {
                return Ok(cached);
            }
        }
        let out = self
            .client
            .get_item()
            .table_name(&self.bucket_table_name)
            .key("pk", AttributeValue::S(Self::storage_counter_pk(table_prefix)))
            .key("sk", AttributeValue::S("BYTES".to_string()))
            .send()
            .await
            .map_err(|e| DbError::Backend(format!("dynamodb get storage counter: {e}")))?;
        let bytes = out
            .item()
            .and_then(|row| row.get("bytes"))
            .and_then(|v| v.as_n().ok())
            .and_then(|n| n.parse::<i64>().ok())
            .map(|n| n.max(0) as u64)
            .unwrap_or(0);
        self.put_storage_cache(table_prefix, bytes);
        Ok(bytes)
    }

    fn put_storage_cache(&self, table_prefix: &str, bytes: u64) {
        let now = Instant::now();
        let mut cache = self.storage_cache.write().unwrap();
        if cache.len() >= STORAGE_CACHE_MAX_ENTRIES {
            cache.retain(|_, (_, exp)| now < *exp);
            if cache.len() >= STORAGE_CACHE_MAX_ENTRIES {
                cache.clear();
            }
        }
        cache.insert(table_prefix.to_string(), (bytes, now + STORAGE_CACHE_TTL));
    }

    async fn load_storage_bytes_consistent(&self, table_prefix: &str) -> DbResult<u64> {
        let out = self
            .client
            .get_item()
            .table_name(&self.bucket_table_name)
            .consistent_read(true)
            .key("pk", AttributeValue::S(Self::storage_counter_pk(table_prefix)))
            .key("sk", AttributeValue::S("BYTES".to_string()))
            .send()
            .await
            .map_err(|e| DbError::Backend(format!("dynamodb get storage counter: {e}")))?;
        let bytes = out
            .item()
            .and_then(|row| row.get("bytes"))
            .and_then(|v| v.as_n().ok())
            .and_then(|n| n.parse::<i64>().ok())
            .map(|n| n.max(0) as u64)
            .unwrap_or(0);
        Ok(bytes)
    }

    /// Strongly consistent item size probe used inside atomic `TransactWriteItems` CAS loops:
    /// - `Ok(None)`: item does not exist (`attribute_not_exists(pk)`).
    /// - `Ok(Some(Some(sz)))`: item exists with `size_bytes = sz`.
    /// - `Ok(Some(None))`: legacy pre-metered item exists without `size_bytes`.
    async fn get_raw_item_size_consistent(
        &self,
        scoped_table: &str,
        key: &KeyValue,
    ) -> DbResult<Option<Option<i64>>> {
        let out = self
            .client
            .get_item()
            .table_name(&self.bucket_table_name)
            .consistent_read(true)
            .key("pk", AttributeValue::S(Self::composite_pk(scoped_table, &key.pk)))
            .key("sk", AttributeValue::S(Self::encode_sk(&key.sk)))
            .send()
            .await
            .map_err(|e| DbError::Backend(format!("dynamodb get_item: {e}")))?;
        let Some(row) = out.item() else {
            return Ok(None);
        };
        let sz = row
            .get("size_bytes")
            .and_then(|v| v.as_n().ok())
            .and_then(|n| n.parse::<i64>().ok());
        Ok(Some(sz))
    }

    fn composite_pk(scoped_table: &str, pk: &str) -> String {
        format!("{scoped_table}#{pk}")
    }

    fn encode_sk(sk: &Option<String>) -> String {
        sk.clone().unwrap_or_else(|| "_".to_string())
    }

    fn decode_sk(raw: &str) -> Option<String> {
        if raw == "_" || raw.is_empty() {
            None
        } else {
            Some(raw.to_string())
        }
    }
}

#[async_trait]
impl DbProvider for DynamoDbBucketProvider {
    async fn get_item(
        &self,
        scoped_table: &str,
        key: &KeyValue,
        consistent_read: bool,
    ) -> DbResult<Option<Item>> {
        let out = self
            .client
            .get_item()
            .table_name(&self.bucket_table_name)
            .consistent_read(consistent_read)
            .key("pk", AttributeValue::S(Self::composite_pk(scoped_table, &key.pk)))
            .key("sk", AttributeValue::S(Self::encode_sk(&key.sk)))
            .send()
            .await
            .map_err(|e| DbError::Backend(format!("dynamodb get_item: {e}")))?;

        Ok(out.item().and_then(parse_ddb_item))
    }

    async fn put_item(&self, scoped_table: &str, item: &Item) -> DbResult<()> {
        // SOLID-008: Combine item write + storage quota `ADD` atomically inside `TransactWriteItems`
        // so crashes or concurrent writers can never drift `STORAGE#<prefix>`.
        self.transact_write(&[(scoped_table.to_string(), WriteOp::Put(item.clone()))])
            .await
    }

    async fn delete_item(&self, scoped_table: &str, key: &KeyValue) -> DbResult<()> {
        // Fast-path no-op if item does not exist; otherwise delete + decrement quota atomically
        // inside `TransactWriteItems` with conditional zero-clamping (`SOLID-008`).
        if self
            .get_raw_item_size_consistent(scoped_table, key)
            .await?
            .is_none()
        {
            return Ok(());
        }
        self.transact_write(&[(scoped_table.to_string(), WriteOp::Delete(key.clone()))])
            .await
    }

    async fn update_item(
        &self,
        scoped_table: &str,
        key: &KeyValue,
        patch_json: &str,
    ) -> DbResult<Item> {
        let existing = self.get_item(scoped_table, key, true).await?;
        let mut base = match existing {
            Some(it) => serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(
                &it.attributes_json,
            )
            .unwrap_or_default(),
            None => serde_json::Map::new(),
        };
        let patch = serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(patch_json)
            .map_err(|e| DbError::InvalidJson(e.to_string()))?;
        for (k, v) in patch {
            if v.is_null() {
                base.remove(&k);
            } else {
                base.insert(k, v);
            }
        }
        let merged = Item {
            pk: key.pk.clone(),
            sk: key.sk.clone(),
            attributes_json: serde_json::to_string(&serde_json::Value::Object(base))
                .map_err(|e| DbError::Backend(e.to_string()))?,
        };
        self.put_item(scoped_table, &merged).await?;
        Ok(merged)
    }

    async fn query(&self, scoped_table: &str, req: &QueryRequest) -> DbResult<QueryResult> {
        let target = req.limit.unwrap_or(100).clamp(1, 1000) as usize;
        let mut items = Vec::new();
        let mut scanned_bytes = 0u64;
        let mut after_sk: Option<String> = None;

        // Paginate across DynamoDB 1 MiB page boundaries up to `target` items (bounded to 5 pages).
        for _ in 0..5 {
            let remaining = target.saturating_sub(items.len());
            if remaining == 0 {
                break;
            }
            let page = self
                .query_page(
                    scoped_table,
                    &QueryPageRequest {
                        table: req.table.clone(),
                        pk: req.pk.clone(),
                        sk_prefix: req.sk_prefix.clone(),
                        after_sk: after_sk.clone(),
                        limit: Some(remaining as u32),
                        consistent_read: req.consistent_read,
                    },
                )
                .await?;
            scanned_bytes += page.scanned_bytes;
            items.extend(page.items);
            match page.next_sk {
                Some(next) if items.len() < target => after_sk = Some(next),
                _ => break,
            }
        }
        Ok(QueryResult {
            items,
            scanned_bytes,
        })
    }

    async fn query_page(
        &self,
        scoped_table: &str,
        req: &QueryPageRequest,
    ) -> DbResult<QueryPageResult> {
        let comp_pk = Self::composite_pk(scoped_table, &req.pk);
        let limit = req.limit.unwrap_or(100).clamp(1, 1000) as i32;
        let sk_prefix = req.sk_prefix.as_deref().filter(|s| !s.is_empty());
        let after_sk = req.after_sk.as_deref().filter(|s| !s.is_empty());

        let mut q = self
            .client
            .query()
            .table_name(&self.bucket_table_name)
            .consistent_read(req.consistent_read)
            .limit(limit);

        match (sk_prefix, after_sk) {
            (Some(prefix), Some(after)) => {
                q = q
                    .key_condition_expression("pk = :pk AND begins_with(sk, :skp)")
                    .expression_attribute_values(":pk", AttributeValue::S(comp_pk.clone()))
                    .expression_attribute_values(":skp", AttributeValue::S(prefix.to_string()))
                    .exclusive_start_key("pk", AttributeValue::S(comp_pk))
                    .exclusive_start_key("sk", AttributeValue::S(after.to_string()));
            }
            (Some(prefix), None) => {
                q = q
                    .key_condition_expression("pk = :pk AND begins_with(sk, :skp)")
                    .expression_attribute_values(":pk", AttributeValue::S(comp_pk))
                    .expression_attribute_values(":skp", AttributeValue::S(prefix.to_string()));
            }
            (None, Some(after)) => {
                q = q
                    .key_condition_expression("pk = :pk AND sk > :after")
                    .expression_attribute_values(":pk", AttributeValue::S(comp_pk))
                    .expression_attribute_values(":after", AttributeValue::S(after.to_string()));
            }
            (None, None) => {
                q = q
                    .key_condition_expression("pk = :pk")
                    .expression_attribute_values(":pk", AttributeValue::S(comp_pk));
            }
        }

        let out = q
            .send()
            .await
            .map_err(|e| DbError::Backend(format!("dynamodb query_page: {e}")))?;

        let mut items = Vec::new();
        let mut scanned_bytes = 0u64;
        for row in out.items() {
            if let Some(it) = parse_ddb_item(row) {
                scanned_bytes += it.byte_size() as u64;
                items.push(it);
            }
        }
        let next_sk = out
            .last_evaluated_key()
            .and_then(|lek| lek.get("sk"))
            .and_then(|v| v.as_s().ok())
            .and_then(|s| Self::decode_sk(s));

        Ok(QueryPageResult {
            items,
            scanned_bytes,
            next_sk,
        })
    }

    async fn scan(&self, _scoped_table: &str, _limit: Option<u32>) -> DbResult<QueryResult> {
        // Never allow full DynamoDB scans across shared multi-tenant bucket tables.
        Err(DbError::ScanDisabled)
    }

    async fn transact_write(&self, scoped_ops: &[(String, WriteOp)]) -> DbResult<()> {
        const MAX_TX_CAS_RETRIES: usize = 8;
        for attempt in 0..MAX_TX_CAS_RETRIES {
            let mut tx_items = Vec::with_capacity(scoped_ops.len().saturating_add(4));
            let mut deltas_by_prefix: HashMap<String, i64> = HashMap::new();
            for (scoped_table, op) in scoped_ops {
                let prefix = Self::tenant_prefix_from_scoped(scoped_table);
                match op {
                    WriteOp::Put(item) => {
                        let existing = self
                            .get_raw_item_size_consistent(
                                scoped_table,
                                &KeyValue {
                                    pk: item.pk.clone(),
                                    sk: item.sk.clone(),
                                },
                            )
                            .await?;
                        let old_size = existing.flatten().unwrap_or(0);
                        let new_size = item.byte_size() as i64;
                        *deltas_by_prefix.entry(prefix).or_insert(0) += new_size - old_size;

                        let mut map = HashMap::new();
                        map.insert(
                            "pk".into(),
                            AttributeValue::S(Self::composite_pk(scoped_table, &item.pk)),
                        );
                        map.insert("sk".into(), AttributeValue::S(Self::encode_sk(&item.sk)));
                        map.insert("raw_pk".into(), AttributeValue::S(item.pk.clone()));
                        map.insert(
                            "scoped_table".into(),
                            AttributeValue::S(scoped_table.to_string()),
                        );
                        map.insert("attrs".into(), AttributeValue::S(item.attributes_json.clone()));
                        map.insert(
                            "size_bytes".into(),
                            AttributeValue::N(new_size.to_string()),
                        );
                        let mut put_b = Put::builder()
                            .table_name(&self.bucket_table_name)
                            .set_item(Some(map));
                        match existing {
                            Some(Some(expected_old)) => {
                                put_b = put_b
                                    .condition_expression(
                                        "attribute_exists(pk) AND size_bytes = :expected_size",
                                    )
                                    .expression_attribute_values(
                                        ":expected_size",
                                        AttributeValue::N(expected_old.to_string()),
                                    );
                            }
                            Some(None) => {
                                put_b = put_b.condition_expression(
                                    "attribute_exists(pk) AND attribute_not_exists(size_bytes)",
                                );
                            }
                            None => {
                                put_b = put_b.condition_expression("attribute_not_exists(pk)");
                            }
                        }
                        let put = put_b.build().map_err(|e| DbError::Backend(e.to_string()))?;
                        tx_items.push(TransactWriteItem::builder().put(put).build());
                    }
                    WriteOp::Delete(key) => {
                        let existing = self
                            .get_raw_item_size_consistent(scoped_table, key)
                            .await?;
                        let old_size = existing.flatten().unwrap_or(0);
                        *deltas_by_prefix.entry(prefix).or_insert(0) -= old_size;

                        let mut del_b = Delete::builder()
                            .table_name(&self.bucket_table_name)
                            .key(
                                "pk",
                                AttributeValue::S(Self::composite_pk(scoped_table, &key.pk)),
                            )
                            .key("sk", AttributeValue::S(Self::encode_sk(&key.sk)));
                        match existing {
                            Some(Some(expected_old)) => {
                                del_b = del_b
                                    .condition_expression(
                                        "attribute_exists(pk) AND size_bytes = :expected_size",
                                    )
                                    .expression_attribute_values(
                                        ":expected_size",
                                        AttributeValue::N(expected_old.to_string()),
                                    );
                            }
                            Some(None) => {
                                del_b = del_b.condition_expression(
                                    "attribute_exists(pk) AND attribute_not_exists(size_bytes)",
                                );
                            }
                            None => {
                                del_b = del_b.condition_expression("attribute_not_exists(pk)");
                            }
                        }
                        let del = del_b.build().map_err(|e| DbError::Backend(e.to_string()))?;
                        tx_items.push(TransactWriteItem::builder().delete(del).build());
                    }
                }
            }
            for (prefix, delta) in &deltas_by_prefix {
                if *delta > 0 {
                    let upd = Update::builder()
                        .table_name(&self.bucket_table_name)
                        .key(
                            "pk",
                            AttributeValue::S(Self::storage_counter_pk(prefix)),
                        )
                        .key("sk", AttributeValue::S("BYTES".to_string()))
                        .update_expression("ADD bytes :delta")
                        .expression_attribute_values(
                            ":delta",
                            AttributeValue::N(delta.to_string()),
                        )
                        .build()
                        .map_err(|e| DbError::Backend(e.to_string()))?;
                    tx_items.push(TransactWriteItem::builder().update(upd).build());
                } else if *delta < 0 {
                    // SOLID-008: Conditional decrement vs conditional zero-clamp ONLY when
                    // `bytes <= :abs_delta` so concurrent positive `ADD`s are NEVER wiped!
                    let abs_delta = delta.unsigned_abs();
                    let cur_bytes = self.load_storage_bytes_consistent(prefix).await?;
                    let upd = if cur_bytes >= abs_delta {
                        Update::builder()
                            .table_name(&self.bucket_table_name)
                            .key(
                                "pk",
                                AttributeValue::S(Self::storage_counter_pk(prefix)),
                            )
                            .key("sk", AttributeValue::S("BYTES".to_string()))
                            .update_expression("ADD bytes :delta")
                            .condition_expression("attribute_exists(pk) AND bytes >= :abs_delta")
                            .expression_attribute_values(
                                ":delta",
                                AttributeValue::N(delta.to_string()),
                            )
                            .expression_attribute_values(
                                ":abs_delta",
                                AttributeValue::N(abs_delta.to_string()),
                            )
                            .build()
                            .map_err(|e| DbError::Backend(e.to_string()))?
                    } else {
                        Update::builder()
                            .table_name(&self.bucket_table_name)
                            .key(
                                "pk",
                                AttributeValue::S(Self::storage_counter_pk(prefix)),
                            )
                            .key("sk", AttributeValue::S("BYTES".to_string()))
                            .update_expression("SET bytes = :zero")
                            .condition_expression(
                                "attribute_not_exists(bytes) OR bytes <= :abs_delta",
                            )
                            .expression_attribute_values(
                                ":zero",
                                AttributeValue::N("0".to_string()),
                            )
                            .expression_attribute_values(
                                ":abs_delta",
                                AttributeValue::N(abs_delta.to_string()),
                            )
                            .build()
                            .map_err(|e| DbError::Backend(e.to_string()))?
                    };
                    tx_items.push(TransactWriteItem::builder().update(upd).build());
                }
            }
            match self
                .client
                .transact_write_items()
                .set_transact_items(Some(tx_items))
                .send()
                .await
            {
                Ok(_) => {
                    let mut cache = self.storage_cache.write().unwrap();
                    for prefix in deltas_by_prefix.keys() {
                        cache.remove(prefix);
                    }
                    return Ok(());
                }
                Err(e) if is_conditional_check_failed(&e) && attempt + 1 < MAX_TX_CAS_RETRIES => {
                    continue;
                }
                Err(e) => {
                    return Err(DbError::Backend(format!("dynamodb transact_write: {e}")));
                }
            }
        }
        Err(DbError::Backend(
            "dynamodb transact_write exceeded CAS retry limit".to_string(),
        ))
    }

    async fn storage_bytes(&self, table_prefix: &str) -> DbResult<u64> {
        self.load_storage_bytes(table_prefix).await
    }
}

fn parse_ddb_item(row: &HashMap<String, AttributeValue>) -> Option<Item> {
    let raw_pk = row.get("raw_pk")?.as_s().ok()?.clone();
    let sk_raw = row.get("sk")?.as_s().ok()?;
    let attrs = row.get("attrs")?.as_s().ok()?.clone();
    Some(Item {
        pk: raw_pk,
        sk: DynamoDbBucketProvider::decode_sk(sk_raw),
        attributes_json: attrs,
    })
}

/// Control-plane DynamoDB store persisting paid `TenantRecord`s and flushing `UsageDelta`s
struct AccountDebitWaiter {
    debit_microcents: u64,
    tx: tokio::sync::oneshot::Sender<std::result::Result<Option<u64>, String>>,
}

#[derive(Default)]
struct AccountDebitQueue {
    running: bool,
    waiters: Vec<AccountDebitWaiter>,
}

struct TenantDebitWaiter {
    debit_microcents: u64,
    storage_meta: Option<(u64, u64, u64)>,
    tx: tokio::sync::oneshot::Sender<std::result::Result<Option<TenantRecord>, String>>,
}

#[derive(Default)]
struct TenantDebitQueue {
    running: bool,
    waiters: Vec<TenantDebitWaiter>,
}

/// Executes a batch of coalesced debits through `apply_fn(total_microcents)`:
/// - Single waiter: runs `apply_fn` once.
/// - Multiple waiters: sums `debit_microcents` (if overflow-free) into ONE durable atomic CAS call
///   and fans out the committed result to every waiter.
/// - If the summed debit fails with `"insufficient"` (partial credits remain), transparently falls
///   back to debiting each waiter individually in FIFO order so in-budget requests succeed and only
///   over-budget requests receive `"insufficient"` (`402 Payment Required`).
async fn execute_coalesced_account_batch<R, F, Fut>(
    batch: Vec<(u64, tokio::sync::oneshot::Sender<std::result::Result<R, String>>)>,
    apply_fn: F,
) where
    R: Clone,
    F: Fn(u64) -> Fut,
    Fut: Future<Output = Result<R>>,
{
    if batch.is_empty() {
        return;
    }
    if batch.len() == 1 {
        let mut iter = batch.into_iter();
        if let Some((cost, tx)) = iter.next() {
            let res = apply_fn(cost).await.map_err(|e| format!("{e:#}"));
            let _ = tx.send(res);
        }
        return;
    }
    let total_opt = batch
        .iter()
        .try_fold(0u64, |acc, (c, _)| acc.checked_add(*c));
    if let Some(total) = total_opt {
        match apply_fn(total).await {
            Ok(val) => {
                for (_, tx) in batch {
                    let _ = tx.send(Ok(val.clone()));
                }
                return;
            }
            Err(e) => {
                let msg = format!("{e:#}");
                if !msg.to_ascii_lowercase().contains("insufficient") {
                    for (_, tx) in batch {
                        let _ = tx.send(Err(msg.clone()));
                    }
                    return;
                }
                // Partial credit headroom: fall through to per-waiter sequential debits so
                // requests that fit within remaining credits succeed cleanly.
            }
        }
    }
    for (cost, tx) in batch {
        let res = apply_fn(cost).await.map_err(|e| format!("{e:#}"));
        let _ = tx.send(res);
    }
}

fn merge_storage_meta(
    items: &[TenantDebitWaiter],
) -> std::result::Result<Option<(u64, u64, u64)>, ()> {
    let mut merged: Option<(u64, u64, u64)> = None;
    for w in items {
        if let Some((m, mb, bytes)) = w.storage_meta {
            match merged {
                None => merged = Some((m, mb, bytes)),
                Some((cur_m, cur_mb, cur_bytes)) if cur_m == m => {
                    merged = Some((cur_m, cur_mb.max(mb), cur_bytes.max(bytes)));
                }
                // Distinct billing months in one batch: fall back to individual sequential debits.
                Some(_) => return Err(()),
            }
        }
    }
    Ok(merged)
}

/// (including synchronous flush on AWS Fargate Spot SIGTERM).
#[derive(Clone)]
pub struct ControlPlaneStore {
    client: DynamoClient,
    table_name: String,
    secrets_cipher: Option<Arc<SecretsCipher>>,
    stacks_only: bool,
    gsi_retry_after_epoch_s: Arc<AtomicU64>,
    account_debit_queues: Arc<Mutex<HashMap<String, Arc<Mutex<AccountDebitQueue>>>>>,
    tenant_debit_queues: Arc<Mutex<HashMap<String, Arc<Mutex<TenantDebitQueue>>>>>,
}

impl ControlPlaneStore {
    pub fn new(client: DynamoClient, table_name: impl Into<String>) -> Self {
        Self {
            client,
            table_name: table_name.into(),
            secrets_cipher: SecretsCipher::from_env().map(Arc::new),
            stacks_only: false,
            gsi_retry_after_epoch_s: Arc::new(AtomicU64::new(0)),
            account_debit_queues: Arc::new(Mutex::new(HashMap::new())),
            tenant_debit_queues: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Read-only stack-topology constructor for `solid-vnet`, which intentionally has no
    /// `SOLID_SECRETS_ENCRYPTION_KEY` in its IAM/ECS task definition (`Grok SOLID-001`).
    pub fn new_for_stacks_only(client: DynamoClient, table_name: impl Into<String>) -> Self {
        Self {
            client,
            table_name: table_name.into(),
            secrets_cipher: None,
            stacks_only: true,
            gsi_retry_after_epoch_s: Arc::new(AtomicU64::new(0)),
            account_debit_queues: Arc::new(Mutex::new(HashMap::new())),
            tenant_debit_queues: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Reads the singleton `CONTROL#VERSION` revision item using an eventually consistent `GetItem`
    /// (~0.5 RCU). Returns `Ok(None)` if the version item has not been created yet on this table.
    pub async fn load_control_version(&self) -> Result<Option<ControlPlaneVersion>> {
        let out = self
            .client
            .get_item()
            .table_name(&self.table_name)
            .consistent_read(false)
            .key("pk", AttributeValue::S(CONTROL_VERSION_PK.to_string()))
            .key("sk", AttributeValue::S(CONTROL_VERSION_SK.to_string()))
            .send()
            .await
            .context("control-plane load_control_version failed")?;
        let Some(row) = out.item() else {
            return Ok(None);
        };
        Ok(Some(ControlPlaneVersion {
            version: parse_u64_attr(row, "control_version"),
            tenants: parse_u64_attr(row, "tenants_version"),
            meters: parse_u64_attr(row, "meters_version"),
            stacks: parse_u64_attr(row, "stacks_version"),
            custom_hostnames: parse_u64_attr(row, "custom_hostnames_version"),
            accounts: parse_u64_attr(row, "accounts_version"),
        }))
    }

    /// Atomically increments `control_version` and each flagged per-category counter in the
    /// singleton `CONTROL#VERSION` item so background sync loops across all replicas notice changes
    /// within one tick without running periodic full-table scans.
    pub async fn bump_control_version(&self, bump: ControlVersionBump) -> Result<()> {
        if !bump.any() {
            return Ok(());
        }
        let mut add_parts = vec!["control_version :one"];
        if bump.tenants {
            add_parts.push("tenants_version :one");
        }
        if bump.meters {
            add_parts.push("meters_version :one");
        }
        if bump.stacks {
            add_parts.push("stacks_version :one");
        }
        if bump.custom_hostnames {
            add_parts.push("custom_hostnames_version :one");
        }
        if bump.accounts {
            add_parts.push("accounts_version :one");
        }
        let expr = format!("ADD {}", add_parts.join(", "));
        self.client
            .update_item()
            .table_name(&self.table_name)
            .key("pk", AttributeValue::S(CONTROL_VERSION_PK.to_string()))
            .key("sk", AttributeValue::S(CONTROL_VERSION_SK.to_string()))
            .update_expression(expr)
            .expression_attribute_values(":one", AttributeValue::N("1".to_string()))
            .send()
            .await
            .context("control-plane bump_control_version failed")?;
        Ok(())
    }

    async fn bump_control_version_best_effort(&self, bump: ControlVersionBump) {
        if !bump.any() {
            return;
        }
        if let Err(e) = self.bump_control_version(bump).await {
            tracing::warn!(?bump, "failed to bump CONTROL#VERSION (safety-net sync will reconcile): {e:#}");
        }
    }

    fn should_try_gsi(&self) -> bool {
        let retry_after = self.gsi_retry_after_epoch_s.load(Ordering::Relaxed);
        retry_after == 0 || now_epoch_s() >= retry_after
    }

    fn mark_gsi_unavailable(&self, reason: &impl std::fmt::Debug) {
        let next_retry = now_epoch_s().saturating_add(GSI_UNAVAILABLE_RETRY_SECS);
        let prev = self.gsi_retry_after_epoch_s.swap(next_retry, Ordering::Relaxed);
        if prev == 0 || now_epoch_s() >= prev {
            tracing::warn!(
                index = SK_PK_INDEX_NAME,
                retry_in_secs = GSI_UNAVAILABLE_RETRY_SECS,
                "GSI unavailable (rolling deploy/backfill?); falling back to eventually-consistent scan: {reason:?}"
            );
        }
    }

    fn mark_gsi_available(&self) {
        if self.gsi_retry_after_epoch_s.load(Ordering::Relaxed) != 0 {
            self.gsi_retry_after_epoch_s.store(0, Ordering::Relaxed);
        }
    }

    /// Queries all items for an exact `sk` (and optional `begins_with(pk, prefix)`) via the
    /// `sk-pk-index` GSI using eventually consistent reads.
    /// Returns `Ok(Some(items))` on success, `Ok(None)` if the GSI is unavailable/backfilling,
    /// or `Err` on unexpected DynamoDB errors.
    async fn try_query_items_by_sk_via_gsi(
        &self,
        sk: &str,
        pk_prefix: Option<&str>,
    ) -> Result<Option<Vec<HashMap<String, AttributeValue>>>> {
        if !self.should_try_gsi() {
            return Ok(None);
        }
        let mut items = Vec::new();
        let mut last_key: Option<HashMap<String, AttributeValue>> = None;
        loop {
            let mut req = self
                .client
                .query()
                .table_name(&self.table_name)
                .index_name(SK_PK_INDEX_NAME)
                .consistent_read(false)
                .expression_attribute_values(":sk", AttributeValue::S(sk.to_string()));
            if let Some(prefix) = pk_prefix {
                req = req
                    .key_condition_expression("sk = :sk AND begins_with(pk, :pkp)")
                    .expression_attribute_values(":pkp", AttributeValue::S(prefix.to_string()));
            } else {
                req = req.key_condition_expression("sk = :sk");
            }
            if let Some(lek) = last_key {
                req = req.set_exclusive_start_key(Some(lek));
            }
            match req.send().await {
                Ok(out) => {
                    self.mark_gsi_available();
                    items.extend(out.items().iter().cloned());
                    match out.last_evaluated_key() {
                        Some(lek) if !lek.is_empty() => last_key = Some(lek.clone()),
                        _ => break,
                    }
                }
                Err(e) if is_gsi_unavailable_error(&e) => {
                    self.mark_gsi_unavailable(&e);
                    return Ok(None);
                }
                Err(e) => {
                    return Err(e).with_context(|| {
                        format!("control-plane GSI query {SK_PK_INDEX_NAME} sk={sk} failed")
                    });
                }
            }
        }
        Ok(Some(items))
    }

    async fn query_items_by_sk_or_scan(
        &self,
        sk: &str,
        pk_prefix: Option<&str>,
        context_label: &'static str,
    ) -> Result<Vec<HashMap<String, AttributeValue>>> {
        if let Some(items) = self.try_query_items_by_sk_via_gsi(sk, pk_prefix).await? {
            return Ok(items);
        }
        let mut items = Vec::new();
        let mut last_key: Option<HashMap<String, AttributeValue>> = None;
        loop {
            let mut req = self
                .client
                .scan()
                .table_name(&self.table_name)
                .consistent_read(false)
                .filter_expression("sk = :sk")
                .expression_attribute_values(":sk", AttributeValue::S(sk.to_string()));
            if let Some(lek) = last_key {
                req = req.set_exclusive_start_key(Some(lek));
            }
            let out = req.send().await.context(context_label)?;
            for row in out.items() {
                if let Some(prefix) = pk_prefix {
                    let ok = row
                        .get("pk")
                        .and_then(|v| v.as_s().ok())
                        .map(|s| s.starts_with(prefix))
                        .unwrap_or(false);
                    if !ok {
                        continue;
                    }
                }
                items.push(row.clone());
            }
            match out.last_evaluated_key() {
                Some(lek) if !lek.is_empty() => last_key = Some(lek.clone()),
                _ => break,
            }
        }
        Ok(items)
    }

    async fn delete_meter_best_effort(&self, tenant_id: &str) {
        let _ = self
            .client
            .delete_item()
            .table_name(&self.table_name)
            .key("pk", AttributeValue::S(format!("METER#{tenant_id}")))
            .key("sk", AttributeValue::S("METER".to_string()))
            .send()
            .await;
    }

    pub fn require_secrets_cipher(&self) -> Result<()> {
        if self.stacks_only {
            anyhow::bail!("stacks-only ControlPlaneStore cannot seal control-plane secrets");
        }
        if self.secrets_cipher.is_none() && !allow_unsealed_secrets_dev() {
            anyhow::bail!(
                "SOLID_SECRETS_ENCRYPTION_KEY is required (set SOLID_ALLOW_UNSEALED_SECRETS_DEV=1 for local dev only)"
            );
        }
        Ok(())
    }

    pub fn with_secrets_cipher(mut self, cipher: Option<Arc<SecretsCipher>>) -> Self {
        self.secrets_cipher = cipher;
        self
    }

    pub fn secrets_cipher(&self) -> Option<&Arc<SecretsCipher>> {
        self.secrets_cipher.as_ref()
    }

    fn serialize_tenant(&self, rec: &TenantRecord) -> Result<String> {
        if let Some(c) = &self.secrets_cipher {
            let sealed = c.seal_tenant_record(rec)?;
            Ok(serde_json::to_string(&sealed)?)
        } else if allow_unsealed_secrets_dev() {
            Ok(serde_json::to_string(rec)?)
        } else {
            anyhow::bail!(
                "refusing to persist TenantRecord without SOLID_SECRETS_ENCRYPTION_KEY (Grok SOLID-001)"
            )
        }
    }

    fn deserialize_tenant(&self, json: &str) -> Result<TenantRecord> {
        let rec = serde_json::from_str::<TenantRecord>(json)?;
        if let Some(c) = &self.secrets_cipher {
            Ok(c.unseal_tenant_record(&rec)?)
        } else {
            Ok(rec)
        }
    }

    fn serialize_account(&self, acc: &AccountRecord) -> Result<String> {
        if let Some(c) = &self.secrets_cipher {
            let sealed = c.seal_account_record(acc)?;
            Ok(serde_json::to_string(&sealed)?)
        } else if allow_unsealed_secrets_dev() {
            Ok(serde_json::to_string(acc)?)
        } else {
            anyhow::bail!(
                "refusing to persist AccountRecord without SOLID_SECRETS_ENCRYPTION_KEY (Grok SOLID-001)"
            )
        }
    }

    fn deserialize_account(&self, json: &str) -> Result<AccountRecord> {
        let acc = serde_json::from_str::<AccountRecord>(json)?;
        if let Some(c) = &self.secrets_cipher {
            Ok(c.unseal_account_record(&acc)?)
        } else {
            Ok(acc)
        }
    }

    pub async fn save_tenant(&self, rec: &TenantRecord) -> Result<()> {
        let json = self.serialize_tenant(rec)?;
        self.client
            .put_item()
            .table_name(&self.table_name)
            .item("pk", AttributeValue::S(format!("TENANT#{}", rec.tenant_id)))
            .item("sk", AttributeValue::S("META".to_string()))
            .item("record_json", AttributeValue::S(json))
            .send()
            .await
            .context("control-plane save_tenant failed")?;
        self.bump_control_version_best_effort(ControlVersionBump::tenants())
            .await;
        Ok(())
    }

    pub async fn load_all_tenants(&self) -> Result<Vec<TenantRecord>> {
        let rows = self
            .query_items_by_sk_or_scan("META", Some("TENANT#"), "control-plane load_all_tenants failed")
            .await?;
        let mut list = Vec::with_capacity(rows.len());
        for row in rows {
            if let Some(Ok(json)) = row.get("record_json").map(|v| v.as_s()) {
                if let Ok(rec) = self.deserialize_tenant(json) {
                    list.push(rec);
                }
            }
        }
        // Merge durable monotonic METER# counters (`SOLID-007`) so replica sync never resets usage.
        if let Ok(meters) = self.load_all_meters().await {
            for rec in &mut list {
                if let Some((egress, fuel, db_bytes)) = meters.get(&rec.tenant_id) {
                    rec.period_egress_bytes = rec.period_egress_bytes.max(*egress);
                    rec.period_fuel_consumed = rec.period_fuel_consumed.max(*fuel);
                    rec.db_storage_bytes = rec.db_storage_bytes.max(*db_bytes);
                }
            }
        }
        Ok(list)
    }

    async fn record_meter_delta_atomic_inner(
        &self,
        tenant_id: &str,
        add_egress_bytes: u64,
        add_fuel: u64,
        latest_db_storage_bytes: Option<u64>,
        bump_version: bool,
    ) -> Result<bool> {
        if add_egress_bytes == 0 && add_fuel == 0 && latest_db_storage_bytes.is_none() {
            return Ok(false);
        }
        let ttl_epoch_s = now_epoch_s().saturating_add(METER_IDLE_TTL_SECS);
        let mut add_parts = Vec::new();
        let mut set_parts = vec!["ttl_epoch_s = :ttl"];
        let mut req = self
            .client
            .update_item()
            .table_name(&self.table_name)
            .key("pk", AttributeValue::S(format!("METER#{tenant_id}")))
            .key("sk", AttributeValue::S("METER".to_string()))
            .expression_attribute_values(":ttl", AttributeValue::N(ttl_epoch_s.to_string()));
        if add_egress_bytes > 0 {
            add_parts.push("egress_bytes :eb");
            req = req.expression_attribute_values(":eb", AttributeValue::N(add_egress_bytes.to_string()));
        }
        if add_fuel > 0 {
            add_parts.push("fuel_consumed :fc");
            req = req.expression_attribute_values(":fc", AttributeValue::N(add_fuel.to_string()));
        }
        if let Some(ds) = latest_db_storage_bytes {
            set_parts.push("db_storage_bytes = :ds");
            req = req.expression_attribute_values(":ds", AttributeValue::N(ds.to_string()));
        }
        let mut expr = String::new();
        if !add_parts.is_empty() {
            expr.push_str("ADD ");
            expr.push_str(&add_parts.join(", "));
            expr.push(' ');
        }
        expr.push_str("SET ");
        expr.push_str(&set_parts.join(", "));
        req.update_expression(expr)
            .send()
            .await
            .with_context(|| format!("record_meter_delta_atomic failed for {tenant_id}"))?;
        if bump_version {
            self.bump_control_version_best_effort(ControlVersionBump::meters())
                .await;
        }
        Ok(true)
    }

    /// Atomically increments a tenant's durable `METER#<tenant_id>` counter (`SOLID-007`).
    pub async fn record_meter_delta_atomic(
        &self,
        tenant_id: &str,
        add_egress_bytes: u64,
        add_fuel: u64,
        latest_db_storage_bytes: Option<u64>,
    ) -> Result<()> {
        self.record_meter_delta_atomic_inner(
            tenant_id,
            add_egress_bytes,
            add_fuel,
            latest_db_storage_bytes,
            true,
        )
        .await?;
        Ok(())
    }

    /// Applies a batch of usage deltas to `METER#<tenant_id>` rows and bumps `meters_version`
    /// at most once for the entire batch.
    pub async fn record_meter_deltas_batch(&self, deltas: &[UsageDelta]) -> Result<()> {
        let mut any_updated = false;
        for d in deltas {
            let updated = self
                .record_meter_delta_atomic_inner(
                    &d.tenant_id,
                    d.egress_bytes,
                    d.fuel_consumed,
                    (d.db_storage_bytes > 0).then_some(d.db_storage_bytes),
                    false,
                )
                .await?;
            any_updated |= updated;
        }
        if any_updated {
            self.bump_control_version_best_effort(ControlVersionBump::meters())
                .await;
        }
        Ok(())
    }

    pub async fn load_all_meters(&self) -> Result<HashMap<String, (u64, u64, u64)>> {
        let rows = self
            .query_items_by_sk_or_scan("METER", Some("METER#"), "control-plane load_all_meters failed")
            .await?;
        let mut map = HashMap::with_capacity(rows.len());
        for row in rows {
            let Some(Ok(pk)) = row.get("pk").map(|v| v.as_s()) else {
                continue;
            };
            let Some(tid) = pk.strip_prefix("METER#") else {
                continue;
            };
            let eb = parse_u64_attr(&row, "egress_bytes");
            let fc = parse_u64_attr(&row, "fuel_consumed");
            let ds = parse_u64_attr(&row, "db_storage_bytes");
            map.insert(tid.to_string(), (eb, fc, ds));
        }
        Ok(map)
    }

    fn balance_pk(account_id: &str) -> String {
        format!("BALANCE#{account_id}")
    }

    /// Reads the dedicated tiny `BALANCE#<account_id>` item (`~150 bytes`, 0.5–1 RCU).
    /// Returns `Ok(None)` if this legacy account has not yet migrated its balance out of `ACCOUNT#`.
    pub async fn load_balance_item(
        &self,
        account_id: &str,
        consistent_read: bool,
    ) -> Result<Option<u64>> {
        let out = self
            .client
            .get_item()
            .table_name(&self.table_name)
            .consistent_read(consistent_read)
            .key("pk", AttributeValue::S(Self::balance_pk(account_id)))
            .key("sk", AttributeValue::S(BALANCE_SK.to_string()))
            .send()
            .await
            .with_context(|| format!("control-plane load_balance_item {account_id} failed"))?;
        let Some(row) = out.item() else {
            return Ok(None);
        };
        Ok(Some(parse_u64_attr(row, "prepaid_microcents")))
    }

    /// Strongly consistent O(1) lookup for an organisation's live prepaid balance (`1 RCU` on
    /// `BALANCE#<account_id>`, falling back to `ACCOUNT#<account_id>` only before lazy migration).
    pub async fn load_account_balance_consistent(&self, account_id: &str) -> Result<Option<u64>> {
        if let Some(bal) = self.load_balance_item(account_id, true).await? {
            return Ok(Some(bal));
        }
        Ok(self
            .load_json_item_consistent::<AccountRecord>(&format!("ACCOUNT#{account_id}"), "ACCOUNT")
            .await?
            .map(|a| a.prepaid_microcents))
    }

    /// Lazily seeds `BALANCE#<account_id>` conditioned on `attribute_not_exists(pk)` so concurrent
    /// replicas racing to migrate a legacy `ACCOUNT#` item can never double-seed or clobber debits.
    /// Returns `Ok(true)` if newly seeded, `Ok(false)` if another writer already created it.
    async fn seed_balance_if_absent(
        &self,
        account_id: &str,
        initial_microcents: u64,
    ) -> Result<bool> {
        let now_s = now_epoch_s();
        let res = self
            .client
            .put_item()
            .table_name(&self.table_name)
            .item("pk", AttributeValue::S(Self::balance_pk(account_id)))
            .item("sk", AttributeValue::S(BALANCE_SK.to_string()))
            .item(
                "prepaid_microcents",
                AttributeValue::N(initial_microcents.to_string()),
            )
            .item("updated_at_epoch_s", AttributeValue::N(now_s.to_string()))
            .condition_expression("attribute_not_exists(pk)")
            .send()
            .await;
        match res {
            Ok(_) => Ok(true),
            Err(e) if is_conditional_check_failed(&e) => Ok(false),
            Err(e) => Err(e).with_context(|| format!("seed_balance_if_absent {account_id} failed")),
        }
    }

    fn build_balance_put_item(
        account_id: &str,
        prepaid_microcents: u64,
        now_s: u64,
    ) -> HashMap<String, AttributeValue> {
        let mut bal_item = HashMap::new();
        bal_item.insert("pk".into(), AttributeValue::S(Self::balance_pk(account_id)));
        bal_item.insert("sk".into(), AttributeValue::S(BALANCE_SK.to_string()));
        bal_item.insert(
            "prepaid_microcents".into(),
            AttributeValue::N(prepaid_microcents.to_string()),
        );
        bal_item.insert("updated_at_epoch_s".into(), AttributeValue::N(now_s.to_string()));
        bal_item
    }

    /// Atomically debits prepaid microcents from the dedicated tiny `BALANCE#<account_id>` item
    /// via conditional `UpdateItem` (`0 RCU + 2 WCU`, zero `ACCOUNT#` rewrites, zero
    /// `CONTROL#VERSION` bumps), returning the post-debit `prepaid_microcents` balance.
    ///
    /// Lazily migrates pre-existing `ACCOUNT#<account_id>` rows on first debit with
    /// `attribute_not_exists(pk)`. Coalesces concurrent in-process debits for the same
    /// `account_id` into a single cancel-safe detached flush worker so burst traffic collapses
    /// into 1-2 DynamoDB writes. Every caller blocks until its exact debit is durably committed
    /// (or fails closed with `insufficient`).
    pub async fn debit_account_overage_atomic(
        &self,
        account_id: &str,
        debit_microcents: u64,
    ) -> Result<Option<u64>> {
        if debit_microcents == 0 {
            return self.load_account_balance_consistent(account_id).await;
        }
        let (tx, rx) = tokio::sync::oneshot::channel();
        let queue = {
            let mut map = self.account_debit_queues.lock().unwrap();
            map.entry(account_id.to_string())
                .or_insert_with(|| Arc::new(Mutex::new(AccountDebitQueue::default())))
                .clone()
        };
        let need_spawn = {
            let mut q = queue.lock().unwrap();
            q.waiters.push(AccountDebitWaiter {
                debit_microcents,
                tx,
            });
            if !q.running {
                q.running = true;
                true
            } else {
                false
            }
        };
        if need_spawn {
            let store = self.clone();
            let acc_id = account_id.to_string();
            let q_arc = queue.clone();
            tokio::spawn(async move {
                struct ResetRunning(Arc<Mutex<AccountDebitQueue>>);
                impl Drop for ResetRunning {
                    fn drop(&mut self) {
                        if let Ok(mut g) = self.0.lock() {
                            g.running = false;
                        }
                    }
                }
                let _guard = ResetRunning(q_arc.clone());
                loop {
                    let batch = {
                        let mut g = q_arc.lock().unwrap();
                        if g.waiters.is_empty() {
                            g.running = false;
                            break;
                        }
                        std::mem::take(&mut g.waiters)
                    };
                    let pairs: Vec<_> = batch
                        .into_iter()
                        .map(|w| (w.debit_microcents, w.tx))
                        .collect();
                    let store_ref = &store;
                    let acc_ref = acc_id.as_str();
                    execute_coalesced_account_batch(pairs, |amt| async move {
                        store_ref
                            .debit_account_overage_atomic_direct(acc_ref, amt)
                            .await
                    })
                    .await;
                }
            });
        }
        rx.await
            .map_err(|_| anyhow::anyhow!("account overage debit coalescer terminated unexpectedly"))?
            .map_err(|m| anyhow::anyhow!(m))
    }

    /// Direct atomic debit on the tiny `BALANCE#<account_id>` item:
    /// 1. Fast path: single conditional `UpdateItem` (`attribute_exists(pk) AND prepaid_microcents >= :amt`)
    ///    with `ReturnValues::AllNew` (0 RCU, 1 baseWCU + 1 gsiWCU = 2 WCU, 0 `CONTROL#VERSION` bumps).
    /// 2. On `ConditionalCheckFailed`: probes tiny `BALANCE#<account_id>` (1 RCU).
    ///    - If present and `< debit_microcents`: rejects immediately with `insufficient`.
    ///    - If absent (legacy account): reads `ACCOUNT#<account_id>` once, conditionally seeds
    ///      `BALANCE#<account_id>` (`attribute_not_exists(pk)`), and retries the atomic `UpdateItem`.
    async fn debit_account_overage_atomic_direct(
        &self,
        account_id: &str,
        debit_microcents: u64,
    ) -> Result<Option<u64>> {
        if debit_microcents == 0 {
            return self.load_account_balance_consistent(account_id).await;
        }
        const MAX_CAS_RETRIES: usize = 28;
        let bal_pk = Self::balance_pk(account_id);
        for attempt in 0..MAX_CAS_RETRIES {
            let now_s = now_epoch_s();
            let res = self
                .client
                .update_item()
                .table_name(&self.table_name)
                .key("pk", AttributeValue::S(bal_pk.clone()))
                .key("sk", AttributeValue::S(BALANCE_SK.to_string()))
                .update_expression(
                    "SET prepaid_microcents = prepaid_microcents - :amt, updated_at_epoch_s = :now",
                )
                .condition_expression("attribute_exists(pk) AND prepaid_microcents >= :amt")
                .expression_attribute_values(":amt", AttributeValue::N(debit_microcents.to_string()))
                .expression_attribute_values(":now", AttributeValue::N(now_s.to_string()))
                .return_values(ReturnValue::AllNew)
                .send()
                .await;
            match res {
                Ok(out) => {
                    let new_bal = match out.attributes() {
                        Some(attrs) => parse_u64_attr(attrs, "prepaid_microcents"),
                        None => self
                            .load_balance_item(account_id, true)
                            .await?
                            .unwrap_or(0),
                    };
                    return Ok(Some(new_bal));
                }
                Err(e) if is_conditional_check_failed(&e) => {
                    if let Some(cur_bal) = self.load_balance_item(account_id, true).await? {
                        if cur_bal < debit_microcents {
                            anyhow::bail!("insufficient organisation prepaid overage credits");
                        }
                        // A concurrent top-up replenished the balance between UpdateItem and GetItem.
                        if attempt + 1 < MAX_CAS_RETRIES {
                            cas_backoff_sleep(attempt).await;
                            continue;
                        }
                    } else {
                        // First debit for a legacy pre-migration account: read `ACCOUNT#` once
                        // and lazily seed `BALANCE#<account_id>` with `attribute_not_exists(pk)`.
                        let Some(acc) = self
                            .load_json_item_consistent::<AccountRecord>(
                                &format!("ACCOUNT#{account_id}"),
                                "ACCOUNT",
                            )
                            .await?
                        else {
                            return Ok(None);
                        };
                        let seeded_by_us = self
                            .seed_balance_if_absent(account_id, acc.prepaid_microcents)
                            .await?;
                        if seeded_by_us && acc.prepaid_microcents < debit_microcents {
                            anyhow::bail!("insufficient organisation prepaid overage credits");
                        }
                        if attempt + 1 < MAX_CAS_RETRIES {
                            continue;
                        }
                    }
                }
                Err(e) => return Err(e).context("debit_account_overage_atomic failed"),
            }
        }
        anyhow::bail!("debit_account_overage_atomic exceeded CAS retries for {account_id}")
    }

    /// Atomically debits prepaid microcents (and optionally updates DB storage billing metadata)
    /// on a standalone `TENANT#<tenant_id>` via CAS (`SOLID-005`), coalescing concurrent in-process
    /// debits for the same `tenant_id` into a cancel-safe detached flush loop.
    pub async fn debit_tenant_overage_atomic(
        &self,
        tenant_id: &str,
        debit_microcents: u64,
        storage_meta: Option<(u64, u64, u64)>,
    ) -> Result<Option<TenantRecord>> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let queue = {
            let mut map = self.tenant_debit_queues.lock().unwrap();
            map.entry(tenant_id.to_string())
                .or_insert_with(|| Arc::new(Mutex::new(TenantDebitQueue::default())))
                .clone()
        };
        let need_spawn = {
            let mut q = queue.lock().unwrap();
            q.waiters.push(TenantDebitWaiter {
                debit_microcents,
                storage_meta,
                tx,
            });
            if !q.running {
                q.running = true;
                true
            } else {
                false
            }
        };
        if need_spawn {
            let store = self.clone();
            let tid = tenant_id.to_string();
            let q_arc = queue.clone();
            tokio::spawn(async move {
                struct ResetRunning(Arc<Mutex<TenantDebitQueue>>);
                impl Drop for ResetRunning {
                    fn drop(&mut self) {
                        if let Ok(mut g) = self.0.lock() {
                            g.running = false;
                        }
                    }
                }
                let _guard = ResetRunning(q_arc.clone());
                loop {
                    let batch = {
                        let mut g = q_arc.lock().unwrap();
                        if g.waiters.is_empty() {
                            g.running = false;
                            break;
                        }
                        std::mem::take(&mut g.waiters)
                    };
                    let merged_meta = merge_storage_meta(&batch);
                    let total_opt = batch
                        .iter()
                        .try_fold(0u64, |acc, w| acc.checked_add(w.debit_microcents));
                    if batch.len() > 1 {
                        if let (Ok(meta), Some(total)) = (merged_meta, total_opt) {
                            match store
                                .debit_tenant_overage_atomic_direct(&tid, total, meta)
                                .await
                            {
                                Ok(val) => {
                                    for w in batch {
                                        let _ = w.tx.send(Ok(val.clone()));
                                    }
                                    continue;
                                }
                                Err(e) => {
                                    let msg = format!("{e:#}");
                                    if !msg.to_ascii_lowercase().contains("insufficient") {
                                        for w in batch {
                                            let _ = w.tx.send(Err(msg.clone()));
                                        }
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                    for w in batch {
                        let res = store
                            .debit_tenant_overage_atomic_direct(
                                &tid,
                                w.debit_microcents,
                                w.storage_meta,
                            )
                            .await
                            .map_err(|e| format!("{e:#}"));
                        let _ = w.tx.send(res);
                    }
                }
            });
        }
        rx.await
            .map_err(|_| anyhow::anyhow!("tenant overage debit coalescer terminated unexpectedly"))?
            .map_err(|m| anyhow::anyhow!(m))
    }

    /// Direct DynamoDB CAS debit for `TENANT#<tenant_id>` with 28 retries and jittered backoff.
    async fn debit_tenant_overage_atomic_direct(
        &self,
        tenant_id: &str,
        debit_microcents: u64,
        storage_meta: Option<(u64, u64, u64)>,
    ) -> Result<Option<TenantRecord>> {
        const MAX_CAS_RETRIES: usize = 28;
        let pk = format!("TENANT#{tenant_id}");
        for attempt in 0..MAX_CAS_RETRIES {
            let out = self
                .client
                .get_item()
                .table_name(&self.table_name)
                .key("pk", AttributeValue::S(pk.clone()))
                .key("sk", AttributeValue::S("META".to_string()))
                .consistent_read(true)
                .send()
                .await
                .with_context(|| format!("load TENANT#{tenant_id} for overage debit failed"))?;
            let Some(row) = out.item() else {
                return Ok(None);
            };
            let Some(Ok(expected_json)) = row.get("record_json").map(|v| v.as_s()) else {
                return Ok(None);
            };
            let expected_json = expected_json.clone();
            let mut updated: TenantRecord = serde_json::from_str(&expected_json)?;
            if debit_microcents > 0 {
                if updated.prepaid_microcents < debit_microcents {
                    anyhow::bail!("insufficient tenant prepaid overage credits");
                }
                updated.prepaid_microcents -= debit_microcents;
            }
            if let Some((month, mb_billed, storage_bytes)) = storage_meta {
                updated.db_storage_billing_month = month;
                updated.db_storage_mb_billed = updated.db_storage_mb_billed.max(mb_billed);
                updated.db_storage_bytes = updated.db_storage_bytes.max(storage_bytes);
            }
            let new_json = serde_json::to_string(&updated)?;
            let res = self
                .client
                .put_item()
                .table_name(&self.table_name)
                .item("pk", AttributeValue::S(pk.clone()))
                .item("sk", AttributeValue::S("META".to_string()))
                .item("record_json", AttributeValue::S(new_json))
                .condition_expression("attribute_exists(pk) AND record_json = :expected_json")
                .expression_attribute_values(
                    ":expected_json",
                    AttributeValue::S(expected_json),
                )
                .send()
                .await;
            match res {
                Ok(_) => {
                    self.bump_control_version_best_effort(ControlVersionBump::tenants())
                        .await;
                    let unsealed = if let Some(c) = &self.secrets_cipher {
                        c.unseal_tenant_record(&updated)?
                    } else {
                        updated
                    };
                    return Ok(Some(unsealed));
                }
                Err(e) if is_conditional_check_failed(&e) && attempt + 1 < MAX_CAS_RETRIES => {
                    cas_backoff_sleep(attempt).await;
                    continue;
                }
                Err(e) => return Err(e).context("debit_tenant_overage_atomic failed"),
            }
        }
        anyhow::bail!("debit_tenant_overage_atomic exceeded CAS retries for {tenant_id}")
    }

    /// Strongly consistent O(1) `GetItem` lookup for a `TenantRecord`.
    pub async fn load_tenant_consistent(&self, tenant_id: &str) -> Result<Option<TenantRecord>> {
        let Some(rec) = self
            .load_json_item_consistent::<TenantRecord>(&format!("TENANT#{tenant_id}"), "META")
            .await?
        else {
            return Ok(None);
        };
        if let Some(c) = &self.secrets_cipher {
            Ok(Some(c.unseal_tenant_record(&rec)?))
        } else {
            Ok(Some(rec))
        }
    }

    /// Generic optimistic CAS mutation on `ACCOUNT#<account_id>` with 12 retries + jittered backoff.
    ///
    /// Overlays live `BALANCE#<account_id>.prepaid_microcents` before running `mutate`.
    /// - When `mutate` does NOT change `prepaid_microcents` (e.g. slot assignment, webhooks,
    ///   fallback policy): writes ONLY `ACCOUNT#<account_id>` and never touches or clobbers
    ///   `BALANCE#<account_id>`.
    /// - When `mutate` explicitly changes `prepaid_microcents`: atomically applies the signed
    ///   delta to `BALANCE#<account_id>` inside `TransactWriteItems` so concurrent overage
    ///   debits are never clobbered.
    pub async fn update_account_cas<F>(
        &self,
        account_id: &str,
        mut mutate: F,
    ) -> Result<Option<AccountRecord>>
    where
        F: FnMut(&mut AccountRecord) -> Result<()>,
    {
        const MAX_CAS_RETRIES: usize = 12;
        let pk = format!("ACCOUNT#{account_id}");
        for attempt in 0..MAX_CAS_RETRIES {
            let out = self
                .client
                .get_item()
                .table_name(&self.table_name)
                .key("pk", AttributeValue::S(pk.clone()))
                .key("sk", AttributeValue::S("ACCOUNT".to_string()))
                .consistent_read(true)
                .send()
                .await
                .with_context(|| format!("load ACCOUNT#{account_id} for CAS update failed"))?;
            let Some(row) = out.item() else {
                return Ok(None);
            };
            let Some(Ok(expected_json)) = row.get("record_json").map(|v| v.as_s()) else {
                return Ok(None);
            };
            let expected_json = expected_json.clone();
            let existing_bal = self.load_balance_item(account_id, true).await?;
            let mut updated = self.deserialize_account(&expected_json)?;
            let before_bal = existing_bal.unwrap_or(updated.prepaid_microcents);
            updated.prepaid_microcents = before_bal;
            mutate(&mut updated)?;
            let after_bal = updated.prepaid_microcents;
            let new_json = self.serialize_account(&updated)?;

            if after_bal == before_bal {
                let res = self
                    .client
                    .put_item()
                    .table_name(&self.table_name)
                    .item("pk", AttributeValue::S(pk.clone()))
                    .item("sk", AttributeValue::S("ACCOUNT".to_string()))
                    .item("record_json", AttributeValue::S(new_json))
                    .condition_expression("attribute_exists(pk) AND record_json = :expected_json")
                    .expression_attribute_values(
                        ":expected_json",
                        AttributeValue::S(expected_json),
                    )
                    .send()
                    .await;
                match res {
                    Ok(_) => {
                        self.bump_control_version_best_effort(ControlVersionBump::accounts())
                            .await;
                        if let Some(live) = self.load_balance_item(account_id, true).await? {
                            updated.prepaid_microcents = live;
                        }
                        return Ok(Some(updated));
                    }
                    Err(e) if is_conditional_check_failed(&e) && attempt + 1 < MAX_CAS_RETRIES => {
                        cas_backoff_sleep(attempt).await;
                        continue;
                    }
                    Err(e) => return Err(e).context("update_account_cas failed"),
                }
            }

            let now_s = now_epoch_s();
            let mut acc_item = HashMap::new();
            acc_item.insert("pk".into(), AttributeValue::S(pk.clone()));
            acc_item.insert("sk".into(), AttributeValue::S("ACCOUNT".to_string()));
            acc_item.insert("record_json".into(), AttributeValue::S(new_json));

            let bal_tx_item = match existing_bal {
                None => TransactWriteItem::builder()
                    .put(
                        Put::builder()
                            .table_name(&self.table_name)
                            .set_item(Some(Self::build_balance_put_item(
                                account_id, after_bal, now_s,
                            )))
                            .condition_expression("attribute_not_exists(pk)")
                            .build()?,
                    )
                    .build(),
                Some(_) if after_bal > before_bal => {
                    let delta = after_bal - before_bal;
                    TransactWriteItem::builder()
                        .update(
                            Update::builder()
                                .table_name(&self.table_name)
                                .key("pk", AttributeValue::S(Self::balance_pk(account_id)))
                                .key("sk", AttributeValue::S(BALANCE_SK.to_string()))
                                .update_expression(
                                    "SET prepaid_microcents = prepaid_microcents + :delta, updated_at_epoch_s = :now",
                                )
                                .condition_expression("attribute_exists(pk)")
                                .expression_attribute_values(
                                    ":delta",
                                    AttributeValue::N(delta.to_string()),
                                )
                                .expression_attribute_values(
                                    ":now",
                                    AttributeValue::N(now_s.to_string()),
                                )
                                .build()?,
                        )
                        .build()
                }
                Some(_) => {
                    let amt = before_bal - after_bal;
                    TransactWriteItem::builder()
                        .update(
                            Update::builder()
                                .table_name(&self.table_name)
                                .key("pk", AttributeValue::S(Self::balance_pk(account_id)))
                                .key("sk", AttributeValue::S(BALANCE_SK.to_string()))
                                .update_expression(
                                    "SET prepaid_microcents = prepaid_microcents - :amt, updated_at_epoch_s = :now",
                                )
                                .condition_expression(
                                    "attribute_exists(pk) AND prepaid_microcents >= :amt",
                                )
                                .expression_attribute_values(
                                    ":amt",
                                    AttributeValue::N(amt.to_string()),
                                )
                                .expression_attribute_values(
                                    ":now",
                                    AttributeValue::N(now_s.to_string()),
                                )
                                .build()?,
                        )
                        .build()
                }
            };

            let tx_items = vec![
                TransactWriteItem::builder()
                    .put(
                        Put::builder()
                            .table_name(&self.table_name)
                            .set_item(Some(acc_item))
                            .condition_expression(
                                "attribute_exists(pk) AND record_json = :expected_json",
                            )
                            .expression_attribute_values(
                                ":expected_json",
                                AttributeValue::S(expected_json),
                            )
                            .build()?,
                    )
                    .build(),
                bal_tx_item,
            ];
            match self
                .client
                .transact_write_items()
                .set_transact_items(Some(tx_items))
                .send()
                .await
            {
                Ok(_) => {
                    self.bump_control_version_best_effort(ControlVersionBump::accounts())
                        .await;
                    if let Some(live) = self.load_balance_item(account_id, true).await? {
                        updated.prepaid_microcents = live;
                    }
                    return Ok(Some(updated));
                }
                Err(e) if is_conditional_check_failed(&e) && attempt + 1 < MAX_CAS_RETRIES => {
                    cas_backoff_sleep(attempt).await;
                    continue;
                }
                Err(e) => return Err(e).context("update_account_cas failed"),
            }
        }
        anyhow::bail!("update_account_cas exceeded CAS retries for {account_id}")
    }

    /// Atomically updates `TENANT#<tenant_id>.subscription_active` via CAS (`SOLID-005`).
    pub async fn set_tenant_subscription_active_atomic(
        &self,
        tenant_id: &str,
        active: bool,
    ) -> Result<bool> {
        const MAX_CAS_RETRIES: usize = 6;
        let pk = format!("TENANT#{tenant_id}");
        for attempt in 0..MAX_CAS_RETRIES {
            let out = self
                .client
                .get_item()
                .table_name(&self.table_name)
                .key("pk", AttributeValue::S(pk.clone()))
                .key("sk", AttributeValue::S("META".to_string()))
                .consistent_read(true)
                .send()
                .await
                .with_context(|| format!("load TENANT#{tenant_id} for subscription update failed"))?;
            let Some(row) = out.item() else {
                return Ok(false);
            };
            let Some(Ok(expected_json)) = row.get("record_json").map(|v| v.as_s()) else {
                return Ok(false);
            };
            let expected_json = expected_json.clone();
            let mut updated: TenantRecord = serde_json::from_str(&expected_json)?;
            if updated.subscription_active == active {
                return Ok(true);
            }
            updated.subscription_active = active;
            let new_json = serde_json::to_string(&updated)?;
            let res = self
                .client
                .put_item()
                .table_name(&self.table_name)
                .item("pk", AttributeValue::S(pk.clone()))
                .item("sk", AttributeValue::S("META".to_string()))
                .item("record_json", AttributeValue::S(new_json))
                .condition_expression("attribute_exists(pk) AND record_json = :expected_json")
                .expression_attribute_values(
                    ":expected_json",
                    AttributeValue::S(expected_json),
                )
                .send()
                .await;
            match res {
                Ok(_) => {
                    self.bump_control_version_best_effort(ControlVersionBump::tenants())
                        .await;
                    return Ok(true);
                }
                Err(e) if is_conditional_check_failed(&e) && attempt + 1 < MAX_CAS_RETRIES => {
                    continue;
                }
                Err(e) => return Err(e).context("set_tenant_subscription_active_atomic failed"),
            }
        }
        anyhow::bail!("set_tenant_subscription_active_atomic exceeded CAS retries for {tenant_id}")
    }

    /// Atomically checks app slot/PAYG capacity on `ACCOUNT#<org_id>`, auto-assigns an active
    /// `PackageSlotRecord` if present, attaches `tenant.tenant_id`, inserts `TENANT#<tenant_id>`,
    /// and claims all `DOMAIN#<host>` locks in a single CAS transaction (`SOLID-007`).
    pub async fn create_app_with_slot_atomic(
        &self,
        account_id: &str,
        tenant: &TenantRecord,
        preferred_tier: Option<PackageTier>,
    ) -> Result<(AccountRecord, TenantRecord)> {
        const MAX_CAS_RETRIES: usize = 12;
        let acc_pk = format!("ACCOUNT#{account_id}");
        let now_s = now_epoch_s();
        for attempt in 0..MAX_CAS_RETRIES {
            let out = self
                .client
                .get_item()
                .table_name(&self.table_name)
                .key("pk", AttributeValue::S(acc_pk.clone()))
                .key("sk", AttributeValue::S("ACCOUNT".to_string()))
                .consistent_read(true)
                .send()
                .await
                .with_context(|| format!("load ACCOUNT#{account_id} for create_app_atomic failed"))?;
            let Some(row) = out.item() else {
                anyhow::bail!("organisation not found");
            };
            let Some(Ok(expected_json)) = row.get("record_json").map(|v| v.as_s()) else {
                anyhow::bail!("organisation not found");
            };
            let expected_json = expected_json.clone();
            let mut updated_acc: AccountRecord = serde_json::from_str(&expected_json)?;
            if let Some(live_bal) = self.load_balance_item(account_id, true).await? {
                updated_acc.prepaid_microcents = live_bal;
            }
            let mut tenant_to_save = tenant.clone();
            if !updated_acc
                .owned_tenants
                .iter()
                .any(|t| t == &tenant.tenant_id)
            {
                if let Err(msg) = updated_acc.can_create_app_at(now_s) {
                    anyhow::bail!("{msg}");
                }
                updated_acc.owned_tenants.push(tenant.tenant_id.clone());
                if let Some(sid) =
                    updated_acc.find_unassigned_active_slot_id(now_s, preferred_tier)
                {
                    if let Some(slot) = updated_acc.slot_by_id_mut(&sid) {
                        slot.assigned_tenant_id = Some(tenant.tenant_id.clone());
                        tenant_to_save.assigned_slot_id = Some(slot.slot_id.clone());
                        tenant_to_save.assigned_package_tier = Some(slot.tier);
                        if tenant_to_save.period_start_epoch_s == 0 {
                            tenant_to_save.period_start_epoch_s = slot.period_start_epoch_s;
                        }
                    }
                }
            }
            let new_acc_json = serde_json::to_string(&updated_acc)?;

            let mut acc_item = HashMap::new();
            acc_item.insert("pk".into(), AttributeValue::S(acc_pk.clone()));
            acc_item.insert("sk".into(), AttributeValue::S("ACCOUNT".to_string()));
            acc_item.insert("record_json".into(), AttributeValue::S(new_acc_json));

            let mut t_item = HashMap::new();
            t_item.insert(
                "pk".into(),
                AttributeValue::S(format!("TENANT#{}", tenant_to_save.tenant_id)),
            );
            t_item.insert("sk".into(), AttributeValue::S("META".to_string()));
            t_item.insert(
                "record_json".into(),
                AttributeValue::S(self.serialize_tenant(&tenant_to_save)?),
            );

            let mut tx_items = vec![
                TransactWriteItem::builder()
                    .put(
                        Put::builder()
                            .table_name(&self.table_name)
                            .set_item(Some(acc_item))
                            .condition_expression(
                                "attribute_exists(pk) AND record_json = :expected_json",
                            )
                            .expression_attribute_values(
                                ":expected_json",
                                AttributeValue::S(expected_json),
                            )
                            .build()?,
                    )
                    .build(),
                TransactWriteItem::builder()
                    .put(
                        Put::builder()
                            .table_name(&self.table_name)
                            .set_item(Some(t_item))
                            .condition_expression("attribute_not_exists(pk)")
                            .build()?,
                    )
                    .build(),
            ];
            for dom in &tenant_to_save.domains {
                let clean = dom.trim().trim_end_matches('.').to_ascii_lowercase();
                if clean.is_empty() {
                    continue;
                }
                let mut d_item = HashMap::new();
                d_item.insert("pk".into(), AttributeValue::S(format!("DOMAIN#{clean}")));
                d_item.insert("sk".into(), AttributeValue::S("LOCK".to_string()));
                d_item.insert(
                    "tenant_id".into(),
                    AttributeValue::S(tenant_to_save.tenant_id.clone()),
                );
                d_item.insert("org_id".into(), AttributeValue::S(account_id.to_string()));
                tx_items.push(
                    TransactWriteItem::builder()
                        .put(
                            Put::builder()
                                .table_name(&self.table_name)
                                .set_item(Some(d_item))
                                .condition_expression(
                                    "attribute_not_exists(pk) OR tenant_id = :tid",
                                )
                                .expression_attribute_values(
                                    ":tid",
                                    AttributeValue::S(tenant_to_save.tenant_id.clone()),
                                )
                                .build()?,
                        )
                        .build(),
                );
            }

            match self
                .client
                .transact_write_items()
                .set_transact_items(Some(tx_items))
                .send()
                .await
            {
                Ok(_) => {
                    self.bump_control_version_best_effort(ControlVersionBump {
                        tenants: true,
                        accounts: true,
                        ..ControlVersionBump::default()
                    })
                    .await;
                    let mut unsealed = if let Some(c) = &self.secrets_cipher {
                        c.unseal_account_record(&updated_acc)?
                    } else {
                        updated_acc
                    };
                    if let Some(live_bal) = self.load_balance_item(account_id, true).await? {
                        unsealed.prepaid_microcents = live_bal;
                    }
                    return Ok((unsealed, tenant_to_save));
                }
                Err(sdk_err) if is_conditional_check_failed(&sdk_err) => {
                    if let Some(
                        aws_sdk_dynamodb::operation::transact_write_items::TransactWriteItemsError::TransactionCanceledException(tce),
                    ) = sdk_err.as_service_error()
                    {
                        let acc_failed = tce
                            .cancellation_reasons()
                            .first()
                            .and_then(|r| r.code())
                            .map(|c| c == "ConditionalCheckFailed")
                            .unwrap_or(false);
                        if acc_failed && attempt + 1 < MAX_CAS_RETRIES {
                            cas_backoff_sleep(attempt).await;
                            continue;
                        }
                    }
                    return Err(sdk_err).context("create_app_atomic condition failed");
                }
                Err(e) => return Err(e).context("create_app_atomic failed"),
            }
        }
        anyhow::bail!("create_app_atomic exceeded CAS retries for {account_id}")
    }

    pub async fn create_app_atomic(
        &self,
        account_id: &str,
        tenant: &TenantRecord,
    ) -> Result<AccountRecord> {
        self.create_app_with_slot_atomic(account_id, tenant, None)
            .await
            .map(|(acc, _)| acc)
    }

    /// Persists a batch of usage deltas to the control-plane ledger table with a 7-day TTL
    /// (`ttl_epoch_s`) so append-only ledger rows expire automatically instead of growing forever.
    pub async fn flush_usage_deltas(&self, deltas: &[UsageDelta]) -> Result<()> {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        let ttl_epoch_s = ((ts / 1000) as u64).saturating_add(USAGE_DELTA_TTL_SECS);
        for d in deltas {
            let json = serde_json::to_string(d)?;
            self.client
                .put_item()
                .table_name(&self.table_name)
                .item("pk", AttributeValue::S(format!("USAGE#{}", d.tenant_id)))
                .item("sk", AttributeValue::S(format!("TS#{ts}")))
                .item("delta_json", AttributeValue::S(json))
                .item("ttl_epoch_s", AttributeValue::N(ttl_epoch_s.to_string()))
                .send()
                .await
                .with_context(|| format!("flush_usage_deltas failed for {}", d.tenant_id))?;
        }
        Ok(())
    }

    fn serialize_stack(&self, stack: &StackRecord) -> Result<String> {
        if let Some(c) = &self.secrets_cipher {
            let sealed = c.seal_stack_record(stack)?;
            Ok(serde_json::to_string(&sealed)?)
        } else if stack.all_health_webhooks().is_empty() || allow_unsealed_secrets_dev() {
            Ok(serde_json::to_string(stack)?)
        } else {
            anyhow::bail!(
                "refusing to persist StackRecord with webhook headers/secret without SOLID_SECRETS_ENCRYPTION_KEY"
            )
        }
    }

    fn deserialize_stack(&self, json: &str) -> Result<StackRecord> {
        let rec = serde_json::from_str::<StackRecord>(json)?;
        if let Some(c) = &self.secrets_cipher {
            Ok(c.unseal_stack_record(&rec)?)
        } else {
            Ok(rec)
        }
    }

    pub async fn save_stack(&self, stack: &StackRecord) -> Result<()> {
        let json = self.serialize_stack(stack)?;
        self.client
            .put_item()
            .table_name(&self.table_name)
            .item("pk", AttributeValue::S(format!("STACK#{}", stack.stack_id)))
            .item("sk", AttributeValue::S("STACK".to_string()))
            .item("record_json", AttributeValue::S(json))
            .send()
            .await
            .context("control-plane save_stack failed")?;
        self.bump_control_version_best_effort(ControlVersionBump::stacks())
            .await;
        Ok(())
    }

    pub async fn load_stack(&self, stack_id: &str) -> Result<Option<StackRecord>> {
        let out = self
            .client
            .get_item()
            .table_name(&self.table_name)
            .key("pk", AttributeValue::S(format!("STACK#{stack_id}")))
            .key("sk", AttributeValue::S("STACK".to_string()))
            .consistent_read(true)
            .send()
            .await
            .context("control-plane load_stack failed")?;
        let Some(row) = out.item() else {
            return Ok(None);
        };
        let Some(Ok(json)) = row.get("record_json").map(|v| v.as_s()) else {
            return Ok(None);
        };
        Ok(Some(self.deserialize_stack(json)?))
    }

    pub async fn delete_stack(&self, stack_id: &str) -> Result<()> {
        self.client
            .delete_item()
            .table_name(&self.table_name)
            .key("pk", AttributeValue::S(format!("STACK#{stack_id}")))
            .key("sk", AttributeValue::S("STACK".to_string()))
            .send()
            .await
            .context("control-plane delete_stack failed")?;
        self.bump_control_version_best_effort(ControlVersionBump::stacks())
            .await;
        Ok(())
    }

    pub async fn load_all_stacks(&self) -> Result<Vec<StackRecord>> {
        let rows = self
            .query_items_by_sk_or_scan("STACK", Some("STACK#"), "control-plane load_all_stacks failed")
            .await?;
        let mut list = Vec::with_capacity(rows.len());
        for row in rows {
            if let Some(Ok(json)) = row.get("record_json").map(|v| v.as_s()) {
                if let Ok(rec) = self.deserialize_stack(json) {
                    list.push(rec);
                }
            }
        }
        Ok(list)
    }

    /// Atomically commits a `StackRecord`, all its `TenantRecord`s, any removed `TenantRecord`s,
    /// and updates the owning `AccountRecord` using optimistic CAS (`record_json = :expected_json`) (`SOLID-007`).
    pub async fn commit_stack_atomic(
        &self,
        stack: &StackRecord,
        tenants_to_upsert: &[TenantRecord],
        tenants_to_delete: &[String],
        account: &AccountRecord,
    ) -> Result<()> {
        const MAX_CAS_RETRIES: usize = 6;
        let acc_pk = format!("ACCOUNT#{}", account.account_id);
        for attempt in 0..MAX_CAS_RETRIES {
            let mut tx_items: Vec<TransactWriteItem> = Vec::new();

            let acc_out = self
                .client
                .get_item()
                .table_name(&self.table_name)
                .key("pk", AttributeValue::S(acc_pk.clone()))
                .key("sk", AttributeValue::S("ACCOUNT".to_string()))
                .consistent_read(true)
                .send()
                .await
                .with_context(|| {
                    format!("load ACCOUNT#{} for commit_stack_atomic failed", account.account_id)
                })?;
            let expected_acc_json = acc_out
                .item()
                .and_then(|row| row.get("record_json"))
                .and_then(|v| v.as_s().ok())
                .cloned();
            let acc_to_write = if let Some(ref exp_json) = expected_acc_json {
                let mut cur: AccountRecord = serde_json::from_str(exp_json)?;
                if let Some(live_bal) = self.load_balance_item(&account.account_id, true).await? {
                    cur.prepaid_microcents = live_bal;
                }
                let now_s = now_epoch_s();
                let mut net_new = 0u32;
                for tid in tenants_to_delete {
                    cur.owned_tenants.retain(|t| t != tid);
                    cur.unassign_tenant_slot(tid);
                }
                for t in tenants_to_upsert {
                    if !cur.owned_tenants.iter().any(|x| x == &t.tenant_id) {
                        net_new += 1;
                    }
                }
                if net_new > 0 {
                    if let Err(msg) = cur.can_create_additional_apps_at(net_new, now_s) {
                        anyhow::bail!("{msg}");
                    }
                }
                for t in tenants_to_upsert {
                    if !cur.owned_tenants.iter().any(|x| x == &t.tenant_id) {
                        cur.owned_tenants.push(t.tenant_id.clone());
                    }
                    if let Some(slot_id) = t.assigned_slot_id.as_deref() {
                        if let Some(slot) = cur.slot_by_id_mut(slot_id) {
                            slot.assigned_tenant_id = Some(t.tenant_id.clone());
                        }
                    } else if cur.slot_for_tenant(&t.tenant_id).is_none() {
                        if let Some(sid) = cur.find_unassigned_active_slot_id(now_s, None) {
                            if let Some(slot) = cur.slot_by_id_mut(&sid) {
                                slot.assigned_tenant_id = Some(t.tenant_id.clone());
                            }
                        }
                    }
                }
                serde_json::to_string(&cur)?
            } else {
                self.serialize_account(account)?
            };

            // 1. Stack record
            let mut stack_item = HashMap::new();
            stack_item.insert(
                "pk".into(),
                AttributeValue::S(format!("STACK#{}", stack.stack_id)),
            );
            stack_item.insert("sk".into(), AttributeValue::S("STACK".to_string()));
            stack_item.insert(
                "record_json".into(),
                AttributeValue::S(self.serialize_stack(stack)?),
            );
            tx_items.push(
                TransactWriteItem::builder()
                    .put(
                        Put::builder()
                            .table_name(&self.table_name)
                            .set_item(Some(stack_item))
                            .build()?,
                    )
                    .build(),
            );

            // 2. Account record (with CAS condition)
            let mut acc_item = HashMap::new();
            acc_item.insert("pk".into(), AttributeValue::S(acc_pk.clone()));
            acc_item.insert("sk".into(), AttributeValue::S("ACCOUNT".to_string()));
            acc_item.insert("record_json".into(), AttributeValue::S(acc_to_write));
            let mut acc_put = Put::builder()
                .table_name(&self.table_name)
                .set_item(Some(acc_item));
            if let Some(ref exp_json) = expected_acc_json {
                acc_put = acc_put
                    .condition_expression("attribute_exists(pk) AND record_json = :expected_json")
                    .expression_attribute_values(
                        ":expected_json",
                        AttributeValue::S(exp_json.clone()),
                    );
            } else {
                acc_put = acc_put.condition_expression("attribute_not_exists(pk)");
            }
            tx_items.push(TransactWriteItem::builder().put(acc_put.build()?).build());

        // 3. Upserted service tenants + conditional DOMAIN#<host> uniqueness locks (SOLID-001)
        for t in tenants_to_upsert {
            let mut t_item = HashMap::new();
            t_item.insert(
                "pk".into(),
                AttributeValue::S(format!("TENANT#{}", t.tenant_id)),
            );
            t_item.insert("sk".into(), AttributeValue::S("META".to_string()));
            t_item.insert(
                "record_json".into(),
                AttributeValue::S(self.serialize_tenant(t)?),
            );
            tx_items.push(
                TransactWriteItem::builder()
                    .put(
                        Put::builder()
                            .table_name(&self.table_name)
                            .set_item(Some(t_item))
                            .build()?,
                    )
                    .build(),
            );
            for dom in &t.domains {
                let clean = dom.trim().trim_end_matches('.').to_ascii_lowercase();
                if clean.is_empty() {
                    continue;
                }
                let mut d_item = HashMap::new();
                d_item.insert("pk".into(), AttributeValue::S(format!("DOMAIN#{clean}")));
                d_item.insert("sk".into(), AttributeValue::S("LOCK".to_string()));
                d_item.insert("tenant_id".into(), AttributeValue::S(t.tenant_id.clone()));
                if let Some(org) = &t.owner_account_id {
                    d_item.insert("org_id".into(), AttributeValue::S(org.clone()));
                }
                tx_items.push(
                    TransactWriteItem::builder()
                        .put(
                            Put::builder()
                                .table_name(&self.table_name)
                                .set_item(Some(d_item))
                                .condition_expression("attribute_not_exists(pk) OR tenant_id = :tid")
                                .expression_attribute_values(
                                    ":tid",
                                    AttributeValue::S(t.tenant_id.clone()),
                                )
                                .build()?,
                        )
                        .build(),
                );
            }
        }

        // 4. Removed service tenants
        for tid in tenants_to_delete {
            tx_items.push(
                TransactWriteItem::builder()
                    .delete(
                        Delete::builder()
                            .table_name(&self.table_name)
                            .key("pk", AttributeValue::S(format!("TENANT#{tid}")))
                            .key("sk", AttributeValue::S("META".to_string()))
                            .build()?,
                    )
                    .build(),
            );
        }

            if tx_items.len() <= 100 {
                match self
                    .client
                    .transact_write_items()
                    .set_transact_items(Some(tx_items))
                    .send()
                    .await
                {
                    Ok(_) => {
                        for tid in tenants_to_delete {
                            self.delete_meter_best_effort(tid).await;
                        }
                        self.bump_control_version_best_effort(ControlVersionBump {
                            tenants: true,
                            meters: !tenants_to_delete.is_empty(),
                            stacks: true,
                            custom_hostnames: false,
                            accounts: true,
                        })
                        .await;
                        return Ok(());
                    }
                    Err(e) if is_conditional_check_failed(&e) && attempt + 1 < MAX_CAS_RETRIES => {
                        continue;
                    }
                    Err(e) => {
                        return Err(e)
                            .context("control-plane commit_stack_atomic TransactWriteItems failed");
                    }
                }
            } else {
                for t in tenants_to_upsert {
                    self.save_tenant(t).await?;
                }
                for tid in tenants_to_delete {
                    let _ = self
                        .client
                        .delete_item()
                        .table_name(&self.table_name)
                        .key("pk", AttributeValue::S(format!("TENANT#{tid}")))
                        .key("sk", AttributeValue::S("META".to_string()))
                        .send()
                        .await;
                    self.delete_meter_best_effort(tid).await;
                }
                let added_ids: Vec<String> =
                    tenants_to_upsert.iter().map(|t| t.tenant_id.clone()).collect();
                self.update_account_tenants_atomic(&account.account_id, &added_ids, tenants_to_delete)
                    .await?;
                self.save_stack(stack).await?;
                if !tenants_to_delete.is_empty() {
                    self.bump_control_version_best_effort(ControlVersionBump {
                        tenants: true,
                        meters: true,
                        ..ControlVersionBump::default()
                    })
                    .await;
                }
                return Ok(());
            }
        }
        anyhow::bail!("commit_stack_atomic exceeded CAS retries")
    }

    /// Atomically updates ONLY `owned_tenants` on `ACCOUNT#<account_id>` via CAS (`SOLID-005`)
    /// so concurrent `prepaid_microcents` debits or Stripe credits are never overwritten.
    pub async fn update_account_tenants_atomic(
        &self,
        account_id: &str,
        add_tenants: &[String],
        remove_tenants: &[String],
    ) -> Result<Option<AccountRecord>> {
        const MAX_CAS_RETRIES: usize = 6;
        let pk = format!("ACCOUNT#{account_id}");
        for attempt in 0..MAX_CAS_RETRIES {
            let out = self
                .client
                .get_item()
                .table_name(&self.table_name)
                .key("pk", AttributeValue::S(pk.clone()))
                .key("sk", AttributeValue::S("ACCOUNT".to_string()))
                .consistent_read(true)
                .send()
                .await
                .with_context(|| format!("load ACCOUNT#{account_id} for tenant list CAS failed"))?;
            let Some(row) = out.item() else {
                return Ok(None);
            };
            let Some(Ok(expected_json)) = row.get("record_json").map(|v| v.as_s()) else {
                return Ok(None);
            };
            let expected_json = expected_json.clone();
            let mut updated: AccountRecord = serde_json::from_str(&expected_json)?;
            for tid in remove_tenants {
                updated.owned_tenants.retain(|t| t != tid);
            }
            for tid in add_tenants {
                if !updated.owned_tenants.iter().any(|t| t == tid) {
                    updated.owned_tenants.push(tid.clone());
                }
            }
            let new_json = serde_json::to_string(&updated)?;
            let res = self
                .client
                .put_item()
                .table_name(&self.table_name)
                .item("pk", AttributeValue::S(pk.clone()))
                .item("sk", AttributeValue::S("ACCOUNT".to_string()))
                .item("record_json", AttributeValue::S(new_json))
                .condition_expression("attribute_exists(pk) AND record_json = :expected_json")
                .expression_attribute_values(
                    ":expected_json",
                    AttributeValue::S(expected_json),
                )
                .send()
                .await;
            match res {
                Ok(_) => {
                    self.bump_control_version_best_effort(ControlVersionBump::accounts())
                        .await;
                    let mut unsealed = if let Some(c) = &self.secrets_cipher {
                        c.unseal_account_record(&updated)?
                    } else {
                        updated
                    };
                    if let Some(live_bal) = self.load_balance_item(account_id, true).await? {
                        unsealed.prepaid_microcents = live_bal;
                    }
                    return Ok(Some(unsealed));
                }
                Err(e) if is_conditional_check_failed(&e) && attempt + 1 < MAX_CAS_RETRIES => {
                    continue;
                }
                Err(e) => return Err(e).context("update_account_tenants_atomic failed"),
            }
        }
        anyhow::bail!("update_account_tenants_atomic exceeded CAS retries for {account_id}")
    }

    /// Atomically updates ONLY `env_vars` on `ACCOUNT#<account_id>` via CAS (`SOLID-005`) so
    /// concurrent `prepaid_microcents` debits or Stripe credits are never clobbered.
    pub async fn update_account_env_atomic(
        &self,
        account_id: &str,
        key: &str,
        entry: Option<EnvVarEntry>,
    ) -> Result<Option<AccountRecord>> {
        const MAX_CAS_RETRIES: usize = 6;
        let pk = format!("ACCOUNT#{account_id}");
        for attempt in 0..MAX_CAS_RETRIES {
            let out = self
                .client
                .get_item()
                .table_name(&self.table_name)
                .key("pk", AttributeValue::S(pk.clone()))
                .key("sk", AttributeValue::S("ACCOUNT".to_string()))
                .consistent_read(true)
                .send()
                .await
                .with_context(|| format!("load ACCOUNT#{account_id} for org env CAS failed"))?;
            let Some(row) = out.item() else {
                return Ok(None);
            };
            let Some(Ok(expected_json)) = row.get("record_json").map(|v| v.as_s()) else {
                return Ok(None);
            };
            let expected_json = expected_json.clone();
            let mut updated = self.deserialize_account(&expected_json)?;
            match &entry {
                Some(v) => {
                    updated.env_vars.insert(key.to_string(), v.clone());
                }
                None => {
                    updated.env_vars.remove(key);
                }
            }
            let new_json = self.serialize_account(&updated)?;
            let res = self
                .client
                .put_item()
                .table_name(&self.table_name)
                .item("pk", AttributeValue::S(pk.clone()))
                .item("sk", AttributeValue::S("ACCOUNT".to_string()))
                .item("record_json", AttributeValue::S(new_json))
                .condition_expression("attribute_exists(pk) AND record_json = :expected_json")
                .expression_attribute_values(
                    ":expected_json",
                    AttributeValue::S(expected_json),
                )
                .send()
                .await;
            match res {
                Ok(_) => {
                    self.bump_control_version_best_effort(ControlVersionBump::accounts())
                        .await;
                    if let Some(live_bal) = self.load_balance_item(account_id, true).await? {
                        updated.prepaid_microcents = live_bal;
                    }
                    return Ok(Some(updated));
                }
                Err(e) if is_conditional_check_failed(&e) && attempt + 1 < MAX_CAS_RETRIES => {
                    continue;
                }
                Err(e) => return Err(e).context("update_account_env_atomic failed"),
            }
        }
        anyhow::bail!("update_account_env_atomic exceeded CAS retries for {account_id}")
    }

    /// Atomically deletes a `StackRecord`, all its service `TenantRecord`s, and detaches those
    /// tenants from `AccountRecord` via CAS (`SOLID-005`: preserves concurrent balance changes).
    pub async fn delete_stack_atomic(
        &self,
        stack_id: &str,
        tenants_to_delete: &[String],
        account: &AccountRecord,
    ) -> Result<()> {
        const MAX_CAS_RETRIES: usize = 6;
        let acc_pk = format!("ACCOUNT#{}", account.account_id);
        if tenants_to_delete.len() + 2 > 100 {
            for tid in tenants_to_delete {
                let _ = self
                    .client
                    .delete_item()
                    .table_name(&self.table_name)
                    .key("pk", AttributeValue::S(format!("TENANT#{tid}")))
                    .key("sk", AttributeValue::S("META".to_string()))
                    .send()
                    .await;
                self.delete_meter_best_effort(tid).await;
            }
            self.update_account_tenants_atomic(&account.account_id, &[], tenants_to_delete)
                .await?;
            self.delete_stack(stack_id).await?;
            if !tenants_to_delete.is_empty() {
                self.bump_control_version_best_effort(ControlVersionBump {
                    tenants: true,
                    meters: true,
                    ..ControlVersionBump::default()
                })
                .await;
            }
            return Ok(());
        }

        for attempt in 0..MAX_CAS_RETRIES {
            let acc_out = self
                .client
                .get_item()
                .table_name(&self.table_name)
                .key("pk", AttributeValue::S(acc_pk.clone()))
                .key("sk", AttributeValue::S("ACCOUNT".to_string()))
                .consistent_read(true)
                .send()
                .await
                .with_context(|| {
                    format!(
                        "load ACCOUNT#{} for delete_stack_atomic failed",
                        account.account_id
                    )
                })?;
            let expected_acc_json = acc_out
                .item()
                .and_then(|row| row.get("record_json"))
                .and_then(|v| v.as_s().ok())
                .cloned();
            let acc_to_write = if let Some(ref exp_json) = expected_acc_json {
                let mut cur: AccountRecord = serde_json::from_str(exp_json)?;
                for tid in tenants_to_delete {
                    cur.owned_tenants.retain(|t| t != tid);
                    cur.unassign_tenant_slot(tid);
                }
                serde_json::to_string(&cur)?
            } else {
                self.serialize_account(account)?
            };

            let mut tx_items: Vec<TransactWriteItem> = Vec::new();
            tx_items.push(
                TransactWriteItem::builder()
                    .delete(
                        Delete::builder()
                            .table_name(&self.table_name)
                            .key("pk", AttributeValue::S(format!("STACK#{stack_id}")))
                            .key("sk", AttributeValue::S("STACK".to_string()))
                            .build()?,
                    )
                    .build(),
            );
            let mut acc_item = HashMap::new();
            acc_item.insert("pk".into(), AttributeValue::S(acc_pk.clone()));
            acc_item.insert("sk".into(), AttributeValue::S("ACCOUNT".to_string()));
            acc_item.insert("record_json".into(), AttributeValue::S(acc_to_write));
            let mut acc_put = Put::builder()
                .table_name(&self.table_name)
                .set_item(Some(acc_item));
            if let Some(ref exp_json) = expected_acc_json {
                acc_put = acc_put
                    .condition_expression("attribute_exists(pk) AND record_json = :expected_json")
                    .expression_attribute_values(
                        ":expected_json",
                        AttributeValue::S(exp_json.clone()),
                    );
            } else {
                acc_put = acc_put.condition_expression("attribute_not_exists(pk)");
            }
            tx_items.push(TransactWriteItem::builder().put(acc_put.build()?).build());
            for tid in tenants_to_delete {
                tx_items.push(
                    TransactWriteItem::builder()
                        .delete(
                            Delete::builder()
                                .table_name(&self.table_name)
                                .key("pk", AttributeValue::S(format!("TENANT#{tid}")))
                                .key("sk", AttributeValue::S("META".to_string()))
                                .build()?,
                        )
                        .build(),
                );
            }
            match self
                .client
                .transact_write_items()
                .set_transact_items(Some(tx_items))
                .send()
                .await
            {
                Ok(_) => {
                    for tid in tenants_to_delete {
                        self.delete_meter_best_effort(tid).await;
                    }
                    self.bump_control_version_best_effort(ControlVersionBump {
                        tenants: true,
                        meters: !tenants_to_delete.is_empty(),
                        stacks: true,
                        custom_hostnames: false,
                        accounts: true,
                    })
                    .await;
                    return Ok(());
                }
                Err(e) if is_conditional_check_failed(&e) && attempt + 1 < MAX_CAS_RETRIES => {
                    continue;
                }
                Err(e) => {
                    return Err(e)
                        .context("control-plane delete_stack_atomic TransactWriteItems failed");
                }
            }
        }
        anyhow::bail!("delete_stack_atomic exceeded CAS retries")
    }

    /// Atomically deletes a single `TenantRecord` and detaches it from its owning `AccountRecord`
    /// via CAS (`SOLID-005`: preserves concurrent `prepaid_microcents` debits/credits).
    pub async fn delete_tenant_atomic(
        &self,
        tenant_id: &str,
        account: &AccountRecord,
    ) -> Result<()> {
        const MAX_CAS_RETRIES: usize = 6;
        let acc_pk = format!("ACCOUNT#{}", account.account_id);
        for attempt in 0..MAX_CAS_RETRIES {
            let acc_out = self
                .client
                .get_item()
                .table_name(&self.table_name)
                .key("pk", AttributeValue::S(acc_pk.clone()))
                .key("sk", AttributeValue::S("ACCOUNT".to_string()))
                .consistent_read(true)
                .send()
                .await
                .with_context(|| {
                    format!(
                        "load ACCOUNT#{} for delete_tenant_atomic failed",
                        account.account_id
                    )
                })?;
            let expected_acc_json = acc_out
                .item()
                .and_then(|row| row.get("record_json"))
                .and_then(|v| v.as_s().ok())
                .cloned();
            let acc_to_write = if let Some(ref exp_json) = expected_acc_json {
                let mut cur: AccountRecord = serde_json::from_str(exp_json)?;
                cur.owned_tenants.retain(|t| t != tenant_id);
                cur.unassign_tenant_slot(tenant_id);
                serde_json::to_string(&cur)?
            } else {
                self.serialize_account(account)?
            };

            let mut acc_item = HashMap::new();
            acc_item.insert("pk".into(), AttributeValue::S(acc_pk.clone()));
            acc_item.insert("sk".into(), AttributeValue::S("ACCOUNT".to_string()));
            acc_item.insert("record_json".into(), AttributeValue::S(acc_to_write));
            let mut acc_put = Put::builder()
                .table_name(&self.table_name)
                .set_item(Some(acc_item));
            if let Some(ref exp_json) = expected_acc_json {
                acc_put = acc_put
                    .condition_expression("attribute_exists(pk) AND record_json = :expected_json")
                    .expression_attribute_values(
                        ":expected_json",
                        AttributeValue::S(exp_json.clone()),
                    );
            } else {
                acc_put = acc_put.condition_expression("attribute_not_exists(pk)");
            }

            let tx_items = vec![
                TransactWriteItem::builder()
                    .delete(
                        Delete::builder()
                            .table_name(&self.table_name)
                            .key("pk", AttributeValue::S(format!("TENANT#{tenant_id}")))
                            .key("sk", AttributeValue::S("META".to_string()))
                            .build()?,
                    )
                    .build(),
                TransactWriteItem::builder().put(acc_put.build()?).build(),
            ];
            match self
                .client
                .transact_write_items()
                .set_transact_items(Some(tx_items))
                .send()
                .await
            {
                Ok(_) => {
                    self.delete_meter_best_effort(tenant_id).await;
                    self.bump_control_version_best_effort(ControlVersionBump {
                        tenants: true,
                        meters: true,
                        stacks: false,
                        custom_hostnames: false,
                        accounts: true,
                    })
                    .await;
                    return Ok(());
                }
                Err(e) if is_conditional_check_failed(&e) && attempt + 1 < MAX_CAS_RETRIES => {
                    continue;
                }
                Err(e) => {
                    return Err(e)
                        .context("control-plane delete_tenant_atomic TransactWriteItems failed");
                }
            }
        }
        anyhow::bail!("delete_tenant_atomic exceeded CAS retries")
    }

    /// Conditionally inserts a brand-new `AccountRecord` (`attribute_not_exists(pk)`) (`SOLID-005`)
    /// together with its initial tiny `BALANCE#<account_id>` item in a single transaction so even
    /// the very first overage debit takes the 0-RCU / 2-WCU fast path.
    pub async fn create_account_unique(&self, rec: &AccountRecord) -> Result<bool> {
        let json = self.serialize_account(rec)?;
        let now_s = now_epoch_s();
        let mut acc_item = HashMap::new();
        acc_item.insert(
            "pk".into(),
            AttributeValue::S(format!("ACCOUNT#{}", rec.account_id)),
        );
        acc_item.insert("sk".into(), AttributeValue::S("ACCOUNT".to_string()));
        acc_item.insert("record_json".into(), AttributeValue::S(json));

        let bal_item = Self::build_balance_put_item(&rec.account_id, rec.prepaid_microcents, now_s);
        let tx_items = vec![
            TransactWriteItem::builder()
                .put(
                    Put::builder()
                        .table_name(&self.table_name)
                        .set_item(Some(acc_item))
                        .condition_expression("attribute_not_exists(pk)")
                        .build()?,
                )
                .build(),
            TransactWriteItem::builder()
                .put(
                    Put::builder()
                        .table_name(&self.table_name)
                        .set_item(Some(bal_item))
                        .condition_expression("attribute_not_exists(pk)")
                        .build()?,
                )
                .build(),
        ];
        match self
            .client
            .transact_write_items()
            .set_transact_items(Some(tx_items))
            .send()
            .await
        {
            Ok(_) => {
                self.bump_control_version_best_effort(ControlVersionBump::accounts())
                    .await;
                Ok(true)
            }
            Err(sdk_err) => {
                if let Some(
                    aws_sdk_dynamodb::operation::transact_write_items::TransactWriteItemsError::TransactionCanceledException(tce),
                ) = sdk_err.as_service_error()
                {
                    if tce
                        .cancellation_reasons()
                        .iter()
                        .any(|r| r.code() == Some("ConditionalCheckFailed"))
                    {
                        return Ok(false);
                    }
                }
                Err(sdk_err).context("control-plane create_account_unique failed")
            }
        }
    }

    /// Persists an `AccountRecord` snapshot and keeps `BALANCE#<account_id>` synchronized without
    /// clobbering concurrent overage debits when `prepaid_microcents` was not explicitly changed.
    pub async fn save_account(&self, rec: &AccountRecord) -> Result<()> {
        let existing_bal = self.load_balance_item(&rec.account_id, true).await?;
        let old_acc_prepaid = if matches!(existing_bal, Some(cur) if cur != rec.prepaid_microcents) {
            self.load_json_item_consistent::<AccountRecord>(
                &format!("ACCOUNT#{}", rec.account_id),
                "ACCOUNT",
            )
            .await?
            .map(|a| a.prepaid_microcents)
        } else {
            None
        };
        let json = self.serialize_account(rec)?;
        self.client
            .put_item()
            .table_name(&self.table_name)
            .item("pk", AttributeValue::S(format!("ACCOUNT#{}", rec.account_id)))
            .item("sk", AttributeValue::S("ACCOUNT".to_string()))
            .item("record_json", AttributeValue::S(json))
            .send()
            .await
            .context("control-plane save_account failed")?;
        match existing_bal {
            None => {
                let _ = self
                    .seed_balance_if_absent(&rec.account_id, rec.prepaid_microcents)
                    .await?;
            }
            Some(cur) if cur == rec.prepaid_microcents => {
                // Balance unchanged — do not touch `BALANCE#<account_id>`.
            }
            Some(_) => {
                // Only update `BALANCE#<account_id>` when `rec.prepaid_microcents` explicitly
                // differs from BOTH the live balance AND the prior `ACCOUNT#` snapshot (avoiding
                // clobbering concurrent debits from a stale `AccountRecord` snapshot).
                if old_acc_prepaid != Some(rec.prepaid_microcents) {
                    let now_s = now_epoch_s();
                    self.client
                        .update_item()
                        .table_name(&self.table_name)
                        .key("pk", AttributeValue::S(Self::balance_pk(&rec.account_id)))
                        .key("sk", AttributeValue::S(BALANCE_SK.to_string()))
                        .update_expression(
                            "SET prepaid_microcents = :val, updated_at_epoch_s = :now",
                        )
                        .expression_attribute_values(
                            ":val",
                            AttributeValue::N(rec.prepaid_microcents.to_string()),
                        )
                        .expression_attribute_values(":now", AttributeValue::N(now_s.to_string()))
                        .send()
                        .await
                        .context("control-plane save_account sync BALANCE# failed")?;
                }
            }
        }
        self.bump_control_version_best_effort(ControlVersionBump::accounts())
            .await;
        Ok(())
    }

    /// O(1) direct `GetItem` lookup for an organisation `AccountRecord`, overlaying the live
    /// `BALANCE#<account_id>.prepaid_microcents` when present.
    pub async fn load_account(&self, account_id: &str) -> Result<Option<AccountRecord>> {
        let Some(rec) = self
            .load_json_item::<AccountRecord>(&format!("ACCOUNT#{account_id}"), "ACCOUNT")
            .await?
        else {
            return Ok(None);
        };
        let mut unsealed = if let Some(c) = &self.secrets_cipher {
            c.unseal_account_record(&rec)?
        } else {
            rec
        };
        if let Some(live_bal) = self.load_balance_item(account_id, false).await? {
            unsealed.prepaid_microcents = live_bal;
        }
        Ok(Some(unsealed))
    }

    /// Strongly consistent O(1) `GetItem` lookup for an organisation `AccountRecord` (`SOLID-003`),
    /// overlaying the strongly consistent `BALANCE#<account_id>.prepaid_microcents` when present.
    pub async fn load_account_consistent(&self, account_id: &str) -> Result<Option<AccountRecord>> {
        let Some(rec) = self
            .load_json_item_consistent::<AccountRecord>(&format!("ACCOUNT#{account_id}"), "ACCOUNT")
            .await?
        else {
            return Ok(None);
        };
        let mut unsealed = if let Some(c) = &self.secrets_cipher {
            c.unseal_account_record(&rec)?
        } else {
            rec
        };
        if let Some(live_bal) = self.load_balance_item(account_id, true).await? {
            unsealed.prepaid_microcents = live_bal;
        }
        Ok(Some(unsealed))
    }

    pub async fn save_user(&self, user: &OrgUser) -> Result<()> {
        self.put_meta(&format!("USER#{}", user.user_id), "USER", user)
            .await?;
        self.bump_control_version_best_effort(ControlVersionBump::accounts())
            .await;
        Ok(())
    }

    /// O(1) direct `GetItem` lookup for an `OrgUser`.
    pub async fn load_user(&self, user_id: &str) -> Result<Option<OrgUser>> {
        self.load_json_item::<OrgUser>(&format!("USER#{user_id}"), "USER")
            .await
    }

    /// Strongly consistent O(1) `GetItem` lookup for an `OrgUser` (`SOLID-003`).
    pub async fn load_user_consistent(&self, user_id: &str) -> Result<Option<OrgUser>> {
        self.load_json_item_consistent::<OrgUser>(&format!("USER#{user_id}"), "USER")
            .await
    }

    pub async fn save_invite(&self, inv: &PasskeyInvite) -> Result<()> {
        self.save_json_item_with_ttl(
            &format!("INVITE#{}", inv.token),
            "INVITE",
            inv,
            inv.expires_at_epoch_s,
        )
        .await?;
        self.bump_control_version_best_effort(ControlVersionBump::accounts())
            .await;
        Ok(())
    }

    /// Atomically consumes a Passkey invite token via optimistic CAS in DynamoDB (`SOLID-005`).
    pub async fn consume_invite_atomic(
        &self,
        token: &str,
        now_s: u64,
    ) -> Result<Option<PasskeyInvite>> {
        const MAX_CAS_RETRIES: usize = 6;
        let pk = format!("INVITE#{token}");
        for attempt in 0..MAX_CAS_RETRIES {
            let out = self
                .client
                .get_item()
                .table_name(&self.table_name)
                .key("pk", AttributeValue::S(pk.clone()))
                .key("sk", AttributeValue::S("INVITE".to_string()))
                .consistent_read(true)
                .send()
                .await
                .with_context(|| format!("load INVITE#{token} failed"))?;
            let Some(row) = out.item() else {
                return Ok(None);
            };
            let Some(Ok(expected_json)) = row.get("record_json").map(|v| v.as_s()) else {
                return Ok(None);
            };
            let expected_json = expected_json.clone();
            let mut inv: PasskeyInvite = serde_json::from_str(&expected_json)?;
            if inv.consumed || now_s > inv.expires_at_epoch_s {
                return Ok(None);
            }
            inv.consumed = true;
            let new_json = serde_json::to_string(&inv)?;
            let res = self
                .client
                .put_item()
                .table_name(&self.table_name)
                .item("pk", AttributeValue::S(pk.clone()))
                .item("sk", AttributeValue::S("INVITE".to_string()))
                .item("record_json", AttributeValue::S(new_json))
                .item("ttl_epoch_s", AttributeValue::N(inv.expires_at_epoch_s.to_string()))
                .condition_expression("attribute_exists(pk) AND record_json = :expected_json")
                .expression_attribute_values(
                    ":expected_json",
                    AttributeValue::S(expected_json),
                )
                .send()
                .await;
            match res {
                Ok(_) => {
                    self.bump_control_version_best_effort(ControlVersionBump::accounts())
                        .await;
                    return Ok(Some(inv));
                }
                Err(e) if is_conditional_check_failed(&e) && attempt + 1 < MAX_CAS_RETRIES => {
                    continue;
                }
                Err(e) => return Err(e).context("consume_invite_atomic failed"),
            }
        }
        Ok(None)
    }

    /// Atomically claims a globally unique DynamoDB lock item (`PK=DOMAIN#<host>`, `SK=LOCK`)
    /// for `tenant_id` using `attribute_not_exists(pk) OR tenant_id = :tid` (SOLID-001).
    /// Returns `Ok(true)` if acquired/owned by `tenant_id`, or `Ok(false)` on cross-tenant collision.
    pub async fn acquire_domain_lock(
        &self,
        hostname: &str,
        tenant_id: &str,
        org_id: Option<&str>,
    ) -> Result<bool> {
        let clean = hostname.trim().trim_end_matches('.').to_ascii_lowercase();
        let mut req = self
            .client
            .put_item()
            .table_name(&self.table_name)
            .item("pk", AttributeValue::S(format!("DOMAIN#{clean}")))
            .item("sk", AttributeValue::S("LOCK".to_string()))
            .item("tenant_id", AttributeValue::S(tenant_id.to_string()))
            .condition_expression("attribute_not_exists(pk) OR tenant_id = :tid")
            .expression_attribute_values(":tid", AttributeValue::S(tenant_id.to_string()));
        if let Some(org) = org_id {
            req = req.item("org_id", AttributeValue::S(org.to_string()));
        }
        match req.send().await {
            Ok(_) => Ok(true),
            Err(e) if is_conditional_check_failed(&e) => Ok(false),
            Err(e) => Err(e).with_context(|| format!("acquire_domain_lock failed for {clean}")),
        }
    }

    /// Releases a `DOMAIN#<host>` lock ONLY if owned by `tenant_id`.
    pub async fn release_domain_lock(&self, hostname: &str, tenant_id: &str) -> Result<()> {
        let clean = hostname.trim().trim_end_matches('.').to_ascii_lowercase();
        let res = self
            .client
            .delete_item()
            .table_name(&self.table_name)
            .key("pk", AttributeValue::S(format!("DOMAIN#{clean}")))
            .key("sk", AttributeValue::S("LOCK".to_string()))
            .condition_expression("tenant_id = :tid")
            .expression_attribute_values(":tid", AttributeValue::S(tenant_id.to_string()))
            .send()
            .await;
        match res {
            Ok(_) => Ok(()),
            Err(e) if is_conditional_check_failed(&e) => Ok(()),
            Err(e) => Err(e).with_context(|| format!("release_domain_lock failed for {clean}")),
        }
    }

    pub async fn save_custom_hostname(&self, rec: &CustomHostnameRecord) -> Result<()> {
        let clean = rec.hostname.trim().trim_end_matches('.').to_ascii_lowercase();
        self.put_meta(&format!("CUSTOM_HOST#{clean}"), "CUSTOM_HOST", rec)
            .await?;
        self.bump_control_version_best_effort(ControlVersionBump::custom_hostnames())
            .await;
        Ok(())
    }

    pub async fn delete_custom_hostname(&self, hostname: &str) -> Result<()> {
        let clean = hostname.trim().trim_end_matches('.').to_ascii_lowercase();
        if clean.is_empty() {
            return Ok(());
        }
        self.delete_json_item(&format!("CUSTOM_HOST#{clean}"), "CUSTOM_HOST")
            .await?;
        self.bump_control_version_best_effort(ControlVersionBump::custom_hostnames())
            .await;
        Ok(())
    }

    pub async fn load_all_custom_hostnames(&self) -> Result<Vec<CustomHostnameRecord>> {
        let rows = self
            .query_items_by_sk_or_scan(
                "CUSTOM_HOST",
                Some("CUSTOM_HOST#"),
                "control-plane load_all_custom_hostnames failed",
            )
            .await?;
        let mut list = Vec::with_capacity(rows.len());
        for row in rows {
            if let Some(Ok(json)) = row.get("record_json").map(|v| v.as_s()) {
                if let Ok(rec) = serde_json::from_str::<CustomHostnameRecord>(json) {
                    list.push(rec);
                }
            }
        }
        Ok(list)
    }

    /// Updates an ALREADY-REGISTERED Passkey credential (e.g. advancing `sign_count` on login)
    /// strictly conditioned on `attribute_exists(pk)` (`SOLID-003`) so a deleted/revoked Passkey
    /// can NEVER be resurrected by a stale replica!
    /// Returns `Ok(true)` if updated, `Ok(false)` if the credential no longer exists (revoked).
    pub async fn save_credential(&self, cred: &PasskeyCredential) -> Result<bool> {
        let res = self
            .client
            .put_item()
            .table_name(&self.table_name)
            .item("pk", AttributeValue::S(format!("CRED#{}", cred.credential_id)))
            .item("sk", AttributeValue::S("CRED".to_string()))
            .item("record_json", AttributeValue::S(serde_json::to_string(cred)?))
            .condition_expression("attribute_exists(pk)")
            .send()
            .await;
        match res {
            Ok(_) => {
                self.bump_control_version_best_effort(ControlVersionBump::accounts())
                    .await;
                Ok(true)
            }
            Err(e) if is_conditional_check_failed(&e) => Ok(false),
            Err(e) => Err(e).context("control-plane save_credential failed"),
        }
    }

    /// Conditionally inserts a brand-new Passkey credential (`attribute_not_exists(pk)`)
    /// for registration (`SOLID-012`, `SOLID-003`).
    /// Returns `Ok(true)` if created, `Ok(false)` if another user already owns `credential_id`.
    pub async fn create_credential(&self, cred: &PasskeyCredential) -> Result<bool> {
        let res = self
            .client
            .put_item()
            .table_name(&self.table_name)
            .item("pk", AttributeValue::S(format!("CRED#{}", cred.credential_id)))
            .item("sk", AttributeValue::S("CRED".to_string()))
            .item("record_json", AttributeValue::S(serde_json::to_string(cred)?))
            .condition_expression("attribute_not_exists(pk)")
            .send()
            .await;
        match res {
            Ok(_) => {
                self.bump_control_version_best_effort(ControlVersionBump::accounts())
                    .await;
                Ok(true)
            }
            Err(e) if is_conditional_check_failed(&e) => Ok(false),
            Err(e) => Err(e).context("control-plane create_credential failed"),
        }
    }

    /// Alias for `create_credential` (`attribute_not_exists(pk)`) retained for compatibility.
    pub async fn save_credential_unique(&self, cred: &PasskeyCredential) -> Result<bool> {
        self.create_credential(cred).await
    }

    /// Strongly consistent (`consistent_read(true)`) O(1) `GetItem` lookup for a Passkey
    /// credential plus its owning user & organisation (`SOLID-003`).
    /// If any of `CRED#`, `USER#`, or `ACCOUNT#` is missing in DynamoDB, immediately evicts the
    /// stale entry from `store` and returns `Ok(false)`.
    pub async fn load_credential_into_store(
        &self,
        cred_id: &str,
        store: &AccountStore,
    ) -> Result<bool> {
        let Some(cred) = self
            .load_json_item_consistent::<PasskeyCredential>(&format!("CRED#{cred_id}"), "CRED")
            .await?
        else {
            store.remove_credential(cred_id);
            return Ok(false);
        };
        let org_id = cred.account_id.clone();
        let user_id = cred.user_id.clone();
        let Some(user) = self.load_user_consistent(&user_id).await? else {
            store.remove_user(&user_id);
            store.remove_credential(cred_id);
            return Ok(false);
        };
        let Some(org) = self.load_account_consistent(&org_id).await? else {
            store.remove_account(&org_id);
            store.remove_credential(cred_id);
            return Ok(false);
        };
        store.upsert_account(org);
        store.upsert_user(user);
        store.upsert_credential(cred);
        Ok(true)
    }

    /// Atomically claims `STRIPE_EVENT#<event_id>` AND credits `ACCOUNT#<account_id>` in a single
    /// DynamoDB `TransactWriteItems` with optimistic concurrency (`record_json = :expected_json`)
    /// so:
    /// - Cold replicas always hydrate the target account from DynamoDB BEFORE claiming the event
    ///   (never losing paid credits on a cold replica or transient DB failure).
    /// - Concurrent webhooks/updates against the same org retry CAS cleanly with ZERO lost updates.
    /// - Duplicate deliveries cancel on Item 0 (`STRIPE_EVENT#`) and return `StripeApplyOutcome::Duplicate`.
    #[allow(clippy::too_many_arguments)]
    pub async fn apply_stripe_credit_atomic(
        &self,
        event_id: &str,
        account_id: &str,
        add_app_slots: u32,
        add_microcents: u64,
        stripe_customer_id: Option<&str>,
        ttl_epoch_s: u64,
    ) -> Result<StripeApplyOutcome> {
        const MAX_CAS_RETRIES: usize = 12;
        let acc_pk = format!("ACCOUNT#{account_id}");
        let evt_pk = format!("STRIPE_EVENT#{event_id}");

        for attempt in 0..MAX_CAS_RETRIES {
            // 1. Read exact raw `record_json` for `ACCOUNT#<account_id>` BEFORE claiming `STRIPE_EVENT#`.
            let out = self
                .client
                .get_item()
                .table_name(&self.table_name)
                .key("pk", AttributeValue::S(acc_pk.clone()))
                .key("sk", AttributeValue::S("ACCOUNT".to_string()))
                .consistent_read(true)
                .send()
                .await
                .with_context(|| format!("load ACCOUNT#{account_id} before Stripe credit failed"))?;

            let Some(row) = out.item() else {
                return Ok(StripeApplyOutcome::AccountNotFound);
            };
            let Some(Ok(expected_json)) = row.get("record_json").map(|v| v.as_s()) else {
                return Ok(StripeApplyOutcome::AccountNotFound);
            };
            let expected_json = expected_json.clone();
            let existing_bal = self.load_balance_item(account_id, true).await?;
            let mut updated: AccountRecord = serde_json::from_str(&expected_json)
                .with_context(|| format!("invalid AccountRecord JSON for {account_id}"))?;

            let effective_before = existing_bal.unwrap_or(updated.prepaid_microcents);
            let effective_after = effective_before.saturating_add(add_microcents);
            updated.prepaid_microcents = effective_after;
            if add_app_slots > 0 {
                updated.paid_app_slots = updated.paid_app_slots.saturating_add(add_app_slots);
                updated.billing_mode = BillingMode::BaseApps;
            }
            if let Some(cid) = stripe_customer_id {
                updated.stripe_customer_id = Some(cid.to_string());
            }
            let new_json = serde_json::to_string(&updated)?;

            // 2. Single atomic `TransactWriteItems`:
            //    Item 0: Put STRIPE_EVENT#<id> if not exists (exactly-once dedup).
            //    Item 1: Put ACCOUNT#<id> conditioned on exact prior `record_json`.
            //    Item 2 (when `add_microcents > 0`): atomic `+ :delta` Update on `BALANCE#<id>`
            //            if already migrated (never clobbering concurrent debits!), OR conditional
            //            `Put` seeding `BALANCE#<id>` with `attribute_not_exists(pk)`.
            let mut evt_item = HashMap::new();
            evt_item.insert("pk".into(), AttributeValue::S(evt_pk.clone()));
            evt_item.insert("sk".into(), AttributeValue::S("EVENT".to_string()));
            evt_item.insert("account_id".into(), AttributeValue::S(account_id.to_string()));
            evt_item.insert("ttl_epoch_s".into(), AttributeValue::N(ttl_epoch_s.to_string()));

            let mut acc_item = HashMap::new();
            acc_item.insert("pk".into(), AttributeValue::S(acc_pk.clone()));
            acc_item.insert("sk".into(), AttributeValue::S("ACCOUNT".to_string()));
            acc_item.insert("record_json".into(), AttributeValue::S(new_json));

            let mut tx_items = vec![
                TransactWriteItem::builder()
                    .put(
                        Put::builder()
                            .table_name(&self.table_name)
                            .set_item(Some(evt_item))
                            .condition_expression("attribute_not_exists(pk)")
                            .build()?,
                    )
                    .build(),
                TransactWriteItem::builder()
                    .put(
                        Put::builder()
                            .table_name(&self.table_name)
                            .set_item(Some(acc_item))
                            .condition_expression(
                                "attribute_exists(pk) AND record_json = :expected_json",
                            )
                            .expression_attribute_values(
                                ":expected_json",
                                AttributeValue::S(expected_json),
                            )
                            .build()?,
                    )
                    .build(),
            ];
            if add_microcents > 0 {
                let now_s = now_epoch_s();
                let bal_tx_item = match existing_bal {
                    Some(_) => TransactWriteItem::builder()
                        .update(
                            Update::builder()
                                .table_name(&self.table_name)
                                .key("pk", AttributeValue::S(Self::balance_pk(account_id)))
                                .key("sk", AttributeValue::S(BALANCE_SK.to_string()))
                                .update_expression(
                                    "SET prepaid_microcents = prepaid_microcents + :delta, updated_at_epoch_s = :now",
                                )
                                .condition_expression("attribute_exists(pk)")
                                .expression_attribute_values(
                                    ":delta",
                                    AttributeValue::N(add_microcents.to_string()),
                                )
                                .expression_attribute_values(
                                    ":now",
                                    AttributeValue::N(now_s.to_string()),
                                )
                                .build()?,
                        )
                        .build(),
                    None => TransactWriteItem::builder()
                        .put(
                            Put::builder()
                                .table_name(&self.table_name)
                                .set_item(Some(Self::build_balance_put_item(
                                    account_id,
                                    effective_after,
                                    now_s,
                                )))
                                .condition_expression("attribute_not_exists(pk)")
                                .build()?,
                        )
                        .build(),
                };
                tx_items.push(bal_tx_item);
            }

            // Reactivate any previously suspended owned tenants now covered by paid slots or PAYG credits.
            let covered_count = if updated.prepaid_microcents >= MICROCENTS_PER_USD {
                updated.owned_tenants.len()
            } else {
                (updated.paid_app_slots as usize).min(updated.owned_tenants.len())
            };
            let mut overflow_reactivate: Vec<String> = Vec::new();
            let mut reactivated_any = false;
            for tid in &updated.owned_tenants[..covered_count] {
                let t_pk = format!("TENANT#{tid}");
                let t_out = self
                    .client
                    .get_item()
                    .table_name(&self.table_name)
                    .key("pk", AttributeValue::S(t_pk.clone()))
                    .key("sk", AttributeValue::S("META".to_string()))
                    .consistent_read(true)
                    .send()
                    .await?;
                let Some(t_exp_json) = t_out
                    .item()
                    .and_then(|r| r.get("record_json"))
                    .and_then(|v| v.as_s().ok())
                    .cloned()
                else {
                    continue;
                };
                let mut t_rec: TenantRecord = serde_json::from_str(&t_exp_json)?;
                if t_rec.subscription_active {
                    continue;
                }
                reactivated_any = true;
                if tx_items.len() < 100 {
                    t_rec.subscription_active = true;
                    let mut t_item = HashMap::new();
                    t_item.insert("pk".into(), AttributeValue::S(t_pk));
                    t_item.insert("sk".into(), AttributeValue::S("META".to_string()));
                    t_item.insert(
                        "record_json".into(),
                        AttributeValue::S(serde_json::to_string(&t_rec)?),
                    );
                    tx_items.push(
                        TransactWriteItem::builder()
                            .put(
                                Put::builder()
                                    .table_name(&self.table_name)
                                    .set_item(Some(t_item))
                                    .condition_expression(
                                        "attribute_exists(pk) AND record_json = :expected_json",
                                    )
                                    .expression_attribute_values(
                                        ":expected_json",
                                        AttributeValue::S(t_exp_json),
                                    )
                                    .build()?,
                            )
                            .build(),
                    );
                } else {
                    overflow_reactivate.push(tid.clone());
                }
            }

            match self
                .client
                .transact_write_items()
                .set_transact_items(Some(tx_items))
                .send()
                .await
            {
                Ok(_) => {
                    for tid in overflow_reactivate {
                        self.set_tenant_subscription_active_atomic(&tid, true).await?;
                    }
                    self.bump_control_version_best_effort(ControlVersionBump {
                        tenants: reactivated_any,
                        accounts: true,
                        ..ControlVersionBump::default()
                    })
                    .await;
                    let mut unsealed = if let Some(c) = &self.secrets_cipher {
                        c.unseal_account_record(&updated)?
                    } else {
                        updated
                    };
                    if let Some(live_bal) = self.load_balance_item(account_id, true).await? {
                        unsealed.prepaid_microcents = live_bal;
                    }
                    return Ok(StripeApplyOutcome::Applied(unsealed));
                }
                Err(sdk_err) => {
                    if let Some(
                        aws_sdk_dynamodb::operation::transact_write_items::TransactWriteItemsError::TransactionCanceledException(tce),
                    ) = sdk_err.as_service_error()
                    {
                        let reasons = tce.cancellation_reasons();
                        let evt_failed = reasons
                            .first()
                            .and_then(|r| r.code())
                            .map(|c| c == "ConditionalCheckFailed")
                            .unwrap_or(false);
                        if evt_failed {
                            return Ok(StripeApplyOutcome::Duplicate);
                        }
                        let other_cas_failed = reasons
                            .iter()
                            .skip(1)
                            .any(|r| r.code() == Some("ConditionalCheckFailed"));
                        if other_cas_failed && attempt + 1 < MAX_CAS_RETRIES {
                            cas_backoff_sleep(attempt).await;
                            continue;
                        }
                    }
                    return Err(sdk_err).context("control-plane apply_stripe_credit_atomic failed");
                }
            }
        }
        anyhow::bail!("apply_stripe_credit_atomic exceeded CAS retries for {account_id}")
    }

    /// Atomically claims a Stripe webhook event ID, revokes Base App slots, AND clears
    /// `subscription_active = false` on all uncovered owned tenants in DynamoDB (`SOLID-005`, `SOLID-007`)
    /// so cancelled/payment-failed subscriptions stop executing immediately across all replicas.
    pub async fn revoke_stripe_slots_atomic(
        &self,
        event_id: &str,
        account_id: &str,
        slots_to_remove: Option<u32>,
        ttl_epoch_s: u64,
    ) -> Result<StripeApplyOutcome> {
        self.revoke_stripe_slots_with_sub_atomic(
            event_id,
            account_id,
            slots_to_remove,
            None,
            false,
            ttl_epoch_s,
        )
        .await
    }

    pub async fn revoke_stripe_slots_with_sub_atomic(
        &self,
        event_id: &str,
        account_id: &str,
        slots_to_remove: Option<u32>,
        stripe_subscription_id: Option<&str>,
        mark_grace: bool,
        ttl_epoch_s: u64,
    ) -> Result<StripeApplyOutcome> {
        const MAX_CAS_RETRIES: usize = 12;
        let acc_pk = format!("ACCOUNT#{account_id}");
        let evt_pk = format!("STRIPE_EVENT#{event_id}");
        let now_s = now_epoch_s();
        for attempt in 0..MAX_CAS_RETRIES {
            let out = self
                .client
                .get_item()
                .table_name(&self.table_name)
                .key("pk", AttributeValue::S(acc_pk.clone()))
                .key("sk", AttributeValue::S("ACCOUNT".to_string()))
                .consistent_read(true)
                .send()
                .await?;
            let Some(row) = out.item() else {
                return Ok(StripeApplyOutcome::AccountNotFound);
            };
            let Some(Ok(expected_json)) = row.get("record_json").map(|v| v.as_s()) else {
                return Ok(StripeApplyOutcome::AccountNotFound);
            };
            let expected_json = expected_json.clone();
            let mut updated: AccountRecord = serde_json::from_str(&expected_json)?;
            if let Some(live_bal) = self.load_balance_item(account_id, true).await? {
                updated.prepaid_microcents = live_bal;
            }
            let mut matched_sub = false;
            if let Some(sub_id) = stripe_subscription_id.filter(|s| !s.is_empty()) {
                for slot in &mut updated.package_slots {
                    if slot.stripe_subscription_id.as_deref() == Some(sub_id) {
                        slot.status = if mark_grace {
                            SlotStatus::Grace
                        } else {
                            SlotStatus::Cancelled
                        };
                        matched_sub = true;
                    }
                }
            }
            if matched_sub {
                updated.sync_paid_app_slots_counter(now_s);
            } else {
                match slots_to_remove {
                    Some(n) => updated.paid_app_slots = updated.paid_app_slots.saturating_sub(n),
                    None => {
                        updated.paid_app_slots = 0;
                        for slot in &mut updated.package_slots {
                            if slot.tier.is_paid() {
                                slot.status = if mark_grace {
                                    SlotStatus::Grace
                                } else {
                                    SlotStatus::Cancelled
                                };
                            }
                        }
                    }
                }
            }
            if updated.paid_app_slots == 0 && updated.prepaid_microcents > 0 {
                updated.billing_mode = BillingMode::Payg;
            }
            let new_json = serde_json::to_string(&updated)?;
            let mut evt_item = HashMap::new();
            evt_item.insert("pk".into(), AttributeValue::S(evt_pk.clone()));
            evt_item.insert("sk".into(), AttributeValue::S("EVENT".to_string()));
            evt_item.insert("account_id".into(), AttributeValue::S(account_id.to_string()));
            evt_item.insert("ttl_epoch_s".into(), AttributeValue::N(ttl_epoch_s.to_string()));
            let mut acc_item = HashMap::new();
            acc_item.insert("pk".into(), AttributeValue::S(acc_pk.clone()));
            acc_item.insert("sk".into(), AttributeValue::S("ACCOUNT".to_string()));
            acc_item.insert("record_json".into(), AttributeValue::S(new_json));
            let mut tx_items = vec![
                TransactWriteItem::builder()
                    .put(
                        Put::builder()
                            .table_name(&self.table_name)
                            .set_item(Some(evt_item))
                            .condition_expression("attribute_not_exists(pk)")
                            .build()?,
                    )
                    .build(),
                TransactWriteItem::builder()
                    .put(
                        Put::builder()
                            .table_name(&self.table_name)
                            .set_item(Some(acc_item))
                            .condition_expression(
                                "attribute_exists(pk) AND record_json = :expected_json",
                            )
                            .expression_attribute_values(
                                ":expected_json",
                                AttributeValue::S(expected_json),
                            )
                            .build()?,
                    )
                    .build(),
            ];

            // SOLID-005: Clear `subscription_active = false` on all owned tenants no longer
            // covered by `paid_app_slots` and persist atomically to DynamoDB!
            let suspend_start = (updated.paid_app_slots as usize).min(updated.owned_tenants.len());
            let mut overflow_suspend: Vec<String> = Vec::new();
            let mut suspended_any = false;
            for tid in &updated.owned_tenants[suspend_start..] {
                let t_pk = format!("TENANT#{tid}");
                let t_out = self
                    .client
                    .get_item()
                    .table_name(&self.table_name)
                    .key("pk", AttributeValue::S(t_pk.clone()))
                    .key("sk", AttributeValue::S("META".to_string()))
                    .consistent_read(true)
                    .send()
                    .await?;
                let Some(t_exp_json) = t_out
                    .item()
                    .and_then(|r| r.get("record_json"))
                    .and_then(|v| v.as_s().ok())
                    .cloned()
                else {
                    continue;
                };
                let mut t_rec: TenantRecord = serde_json::from_str(&t_exp_json)?;
                if !t_rec.subscription_active {
                    continue;
                }
                suspended_any = true;
                if tx_items.len() < 100 {
                    t_rec.subscription_active = false;
                    let mut t_item = HashMap::new();
                    t_item.insert("pk".into(), AttributeValue::S(t_pk));
                    t_item.insert("sk".into(), AttributeValue::S("META".to_string()));
                    t_item.insert(
                        "record_json".into(),
                        AttributeValue::S(serde_json::to_string(&t_rec)?),
                    );
                    tx_items.push(
                        TransactWriteItem::builder()
                            .put(
                                Put::builder()
                                    .table_name(&self.table_name)
                                    .set_item(Some(t_item))
                                    .condition_expression(
                                        "attribute_exists(pk) AND record_json = :expected_json",
                                    )
                                    .expression_attribute_values(
                                        ":expected_json",
                                        AttributeValue::S(t_exp_json),
                                    )
                                    .build()?,
                            )
                            .build(),
                    );
                } else {
                    overflow_suspend.push(tid.clone());
                }
            }

            match self
                .client
                .transact_write_items()
                .set_transact_items(Some(tx_items))
                .send()
                .await
            {
                Ok(_) => {
                    for tid in overflow_suspend {
                        self.set_tenant_subscription_active_atomic(&tid, false)
                            .await?;
                    }
                    self.bump_control_version_best_effort(ControlVersionBump {
                        tenants: suspended_any,
                        accounts: true,
                        ..ControlVersionBump::default()
                    })
                    .await;
                    let mut unsealed = if let Some(c) = &self.secrets_cipher {
                        c.unseal_account_record(&updated)?
                    } else {
                        updated
                    };
                    if let Some(live_bal) = self.load_balance_item(account_id, true).await? {
                        unsealed.prepaid_microcents = live_bal;
                    }
                    return Ok(StripeApplyOutcome::Applied(unsealed));
                }
                Err(sdk_err) => {
                    if let Some(
                        aws_sdk_dynamodb::operation::transact_write_items::TransactWriteItemsError::TransactionCanceledException(tce),
                    ) = sdk_err.as_service_error()
                    {
                        let reasons = tce.cancellation_reasons();
                        if reasons
                            .first()
                            .and_then(|r| r.code())
                            .map(|c| c == "ConditionalCheckFailed")
                            .unwrap_or(false)
                        {
                            return Ok(StripeApplyOutcome::Duplicate);
                        }
                        if reasons
                            .iter()
                            .skip(1)
                            .any(|r| r.code() == Some("ConditionalCheckFailed"))
                            && attempt + 1 < MAX_CAS_RETRIES
                        {
                            continue;
                        }
                    }
                    return Err(sdk_err).context("revoke_stripe_slots_atomic failed");
                }
            }
        }
        anyhow::bail!("revoke_stripe_slots_atomic exceeded CAS retries for {account_id}")
    }

    /// Atomically claims a Stripe refund webhook event ID and debits `prepaid_microcents` (`SOLID-007`)
    /// on both `ACCOUNT#<account_id>` and the authoritative `BALANCE#<account_id>` item with
    /// race-safe conditional saturating subtraction (never clobbering concurrent debits or top-ups).
    pub async fn apply_stripe_refund_atomic(
        &self,
        event_id: &str,
        account_id: &str,
        refund_microcents: u64,
        ttl_epoch_s: u64,
    ) -> Result<StripeApplyOutcome> {
        const MAX_CAS_RETRIES: usize = 12;
        let acc_pk = format!("ACCOUNT#{account_id}");
        let evt_pk = format!("STRIPE_EVENT#{event_id}");
        for attempt in 0..MAX_CAS_RETRIES {
            let out = self
                .client
                .get_item()
                .table_name(&self.table_name)
                .key("pk", AttributeValue::S(acc_pk.clone()))
                .key("sk", AttributeValue::S("ACCOUNT".to_string()))
                .consistent_read(true)
                .send()
                .await?;
            let Some(row) = out.item() else {
                return Ok(StripeApplyOutcome::AccountNotFound);
            };
            let Some(Ok(expected_json)) = row.get("record_json").map(|v| v.as_s()) else {
                return Ok(StripeApplyOutcome::AccountNotFound);
            };
            let expected_json = expected_json.clone();
            let existing_bal = self.load_balance_item(account_id, true).await?;
            let mut updated: AccountRecord = serde_json::from_str(&expected_json)?;
            let effective_before = existing_bal.unwrap_or(updated.prepaid_microcents);
            let effective_after = effective_before.saturating_sub(refund_microcents);
            updated.prepaid_microcents = effective_after;
            let new_json = serde_json::to_string(&updated)?;
            let mut evt_item = HashMap::new();
            evt_item.insert("pk".into(), AttributeValue::S(evt_pk.clone()));
            evt_item.insert("sk".into(), AttributeValue::S("EVENT".to_string()));
            evt_item.insert("account_id".into(), AttributeValue::S(account_id.to_string()));
            evt_item.insert("ttl_epoch_s".into(), AttributeValue::N(ttl_epoch_s.to_string()));
            let mut acc_item = HashMap::new();
            acc_item.insert("pk".into(), AttributeValue::S(acc_pk.clone()));
            acc_item.insert("sk".into(), AttributeValue::S("ACCOUNT".to_string()));
            acc_item.insert("record_json".into(), AttributeValue::S(new_json));
            let mut tx_items = vec![
                TransactWriteItem::builder()
                    .put(
                        Put::builder()
                            .table_name(&self.table_name)
                            .set_item(Some(evt_item))
                            .condition_expression("attribute_not_exists(pk)")
                            .build()?,
                    )
                    .build(),
                TransactWriteItem::builder()
                    .put(
                        Put::builder()
                            .table_name(&self.table_name)
                            .set_item(Some(acc_item))
                            .condition_expression(
                                "attribute_exists(pk) AND record_json = :expected_json",
                            )
                            .expression_attribute_values(
                                ":expected_json",
                                AttributeValue::S(expected_json),
                            )
                            .build()?,
                    )
                    .build(),
            ];
            if refund_microcents > 0 {
                let now_s = now_epoch_s();
                let bal_tx_item = match existing_bal {
                    None => TransactWriteItem::builder()
                        .put(
                            Put::builder()
                                .table_name(&self.table_name)
                                .set_item(Some(Self::build_balance_put_item(
                                    account_id,
                                    effective_after,
                                    now_s,
                                )))
                                .condition_expression("attribute_not_exists(pk)")
                                .build()?,
                        )
                        .build(),
                    Some(cur) if cur >= refund_microcents => TransactWriteItem::builder()
                        .update(
                            Update::builder()
                                .table_name(&self.table_name)
                                .key("pk", AttributeValue::S(Self::balance_pk(account_id)))
                                .key("sk", AttributeValue::S(BALANCE_SK.to_string()))
                                .update_expression(
                                    "SET prepaid_microcents = prepaid_microcents - :amt, updated_at_epoch_s = :now",
                                )
                                .condition_expression(
                                    "attribute_exists(pk) AND prepaid_microcents >= :amt",
                                )
                                .expression_attribute_values(
                                    ":amt",
                                    AttributeValue::N(refund_microcents.to_string()),
                                )
                                .expression_attribute_values(
                                    ":now",
                                    AttributeValue::N(now_s.to_string()),
                                )
                                .build()?,
                        )
                        .build(),
                    Some(_) => TransactWriteItem::builder()
                        .update(
                            Update::builder()
                                .table_name(&self.table_name)
                                .key("pk", AttributeValue::S(Self::balance_pk(account_id)))
                                .key("sk", AttributeValue::S(BALANCE_SK.to_string()))
                                .update_expression(
                                    "SET prepaid_microcents = :zero, updated_at_epoch_s = :now",
                                )
                                .condition_expression(
                                    "attribute_exists(pk) AND prepaid_microcents <= :amt",
                                )
                                .expression_attribute_values(":zero", AttributeValue::N("0".into()))
                                .expression_attribute_values(
                                    ":amt",
                                    AttributeValue::N(refund_microcents.to_string()),
                                )
                                .expression_attribute_values(
                                    ":now",
                                    AttributeValue::N(now_s.to_string()),
                                )
                                .build()?,
                        )
                        .build(),
                };
                tx_items.push(bal_tx_item);
            }
            match self
                .client
                .transact_write_items()
                .set_transact_items(Some(tx_items))
                .send()
                .await
            {
                Ok(_) => {
                    self.bump_control_version_best_effort(ControlVersionBump::accounts())
                        .await;
                    let mut unsealed = if let Some(c) = &self.secrets_cipher {
                        c.unseal_account_record(&updated)?
                    } else {
                        updated
                    };
                    if let Some(live_bal) = self.load_balance_item(account_id, true).await? {
                        unsealed.prepaid_microcents = live_bal;
                    }
                    return Ok(StripeApplyOutcome::Applied(unsealed));
                }
                Err(sdk_err) => {
                    if let Some(
                        aws_sdk_dynamodb::operation::transact_write_items::TransactWriteItemsError::TransactionCanceledException(tce),
                    ) = sdk_err.as_service_error()
                    {
                        let reasons = tce.cancellation_reasons();
                        if reasons
                            .first()
                            .and_then(|r| r.code())
                            .map(|c| c == "ConditionalCheckFailed")
                            .unwrap_or(false)
                        {
                            return Ok(StripeApplyOutcome::Duplicate);
                        }
                        if reasons
                            .iter()
                            .skip(1)
                            .any(|r| r.code() == Some("ConditionalCheckFailed"))
                            && attempt + 1 < MAX_CAS_RETRIES
                        {
                            cas_backoff_sleep(attempt).await;
                            continue;
                        }
                    }
                    return Err(sdk_err).context("apply_stripe_refund_atomic failed");
                }
            }
        }
        anyhow::bail!("apply_stripe_refund_atomic exceeded CAS retries for {account_id}")
    }

    /// Atomically claims `STRIPE_EVENT#<event_id>`, inserts newly purchased Starter/Pro/Scale
    /// `PackageSlotRecord`s onto `ACCOUNT#<account_id>`, and optionally assigns the first slot
    /// in-place to `assign_tenant_id` (reactivating a stopped/grace app and releasing any trial slot
    /// without extending its 40-day expiry).
    #[allow(clippy::too_many_arguments)]
    pub async fn apply_stripe_packages_atomic(
        &self,
        event_id: &str,
        account_id: &str,
        new_slots: &[PackageSlotRecord],
        stripe_customer_id: Option<&str>,
        assign_tenant_id: Option<&str>,
        now_s: u64,
        ttl_epoch_s: u64,
    ) -> Result<StripeApplyOutcome> {
        const MAX_CAS_RETRIES: usize = 12;
        let acc_pk = format!("ACCOUNT#{account_id}");
        let evt_pk = format!("STRIPE_EVENT#{event_id}");

        for attempt in 0..MAX_CAS_RETRIES {
            let out = self
                .client
                .get_item()
                .table_name(&self.table_name)
                .key("pk", AttributeValue::S(acc_pk.clone()))
                .key("sk", AttributeValue::S("ACCOUNT".to_string()))
                .consistent_read(true)
                .send()
                .await
                .with_context(|| format!("load ACCOUNT#{account_id} for Stripe packages failed"))?;
            let Some(row) = out.item() else {
                return Ok(StripeApplyOutcome::AccountNotFound);
            };
            let Some(Ok(expected_json)) = row.get("record_json").map(|v| v.as_s()) else {
                return Ok(StripeApplyOutcome::AccountNotFound);
            };
            let expected_json = expected_json.clone();
            let mut updated: AccountRecord = serde_json::from_str(&expected_json)?;
            if let Some(cid) = stripe_customer_id {
                updated.stripe_customer_id = Some(cid.to_string());
            }
            let first_slot = new_slots.first().cloned();
            let added_summary: Vec<serde_json::Value> = new_slots
                .iter()
                .map(|s| {
                    serde_json::json!({
                        "slot_id": s.slot_id,
                        "tier": s.tier,
                        "interval": s.interval
                    })
                })
                .collect();
            updated.package_slots.extend_from_slice(new_slots);
            updated.sync_paid_app_slots_counter(now_s);
            updated.billing_mode = BillingMode::BaseApps;
            updated.record_audit(
                None,
                None,
                "slot_purchased",
                serde_json::json!({ "stripe_event_id": event_id, "slots": added_summary }),
                now_s,
            );

            let mut assigned_pair: Option<(String, PackageSlotRecord)> = None;
            if let (Some(tid), Some(first)) = (assign_tenant_id, first_slot) {
                if updated.owned_tenants.iter().any(|t| t == tid) {
                    if let Ok((slot, _)) = updated.assign_slot_to_tenant(&first.slot_id, tid, None, now_s) {
                        updated.record_audit(
                            None,
                            None,
                            "slot_assigned",
                            serde_json::json!({ "slot_id": slot.slot_id, "app_id": tid, "source": "stripe_checkout" }),
                            now_s,
                        );
                        assigned_pair = Some((tid.to_string(), slot));
                    }
                }
            }

            let new_json = serde_json::to_string(&updated)?;
            let mut evt_item = HashMap::new();
            evt_item.insert("pk".into(), AttributeValue::S(evt_pk.clone()));
            evt_item.insert("sk".into(), AttributeValue::S("EVENT".to_string()));
            evt_item.insert("account_id".into(), AttributeValue::S(account_id.to_string()));
            evt_item.insert("ttl_epoch_s".into(), AttributeValue::N(ttl_epoch_s.to_string()));

            let mut acc_item = HashMap::new();
            acc_item.insert("pk".into(), AttributeValue::S(acc_pk.clone()));
            acc_item.insert("sk".into(), AttributeValue::S("ACCOUNT".to_string()));
            acc_item.insert("record_json".into(), AttributeValue::S(new_json));

            let mut tx_items = vec![
                TransactWriteItem::builder()
                    .put(
                        Put::builder()
                            .table_name(&self.table_name)
                            .set_item(Some(evt_item))
                            .condition_expression("attribute_not_exists(pk)")
                            .build()?,
                    )
                    .build(),
                TransactWriteItem::builder()
                    .put(
                        Put::builder()
                            .table_name(&self.table_name)
                            .set_item(Some(acc_item))
                            .condition_expression(
                                "attribute_exists(pk) AND record_json = :expected_json",
                            )
                            .expression_attribute_values(
                                ":expected_json",
                                AttributeValue::S(expected_json),
                            )
                            .build()?,
                    )
                    .build(),
            ];

            let mut updated_tenant = false;
            if let Some((ref tid, ref slot)) = assigned_pair {
                let t_pk = format!("TENANT#{tid}");
                let t_out = self
                    .client
                    .get_item()
                    .table_name(&self.table_name)
                    .key("pk", AttributeValue::S(t_pk.clone()))
                    .key("sk", AttributeValue::S("META".to_string()))
                    .consistent_read(true)
                    .send()
                    .await?;
                if let Some(t_exp_json) = t_out
                    .item()
                    .and_then(|r| r.get("record_json"))
                    .and_then(|v| v.as_s().ok())
                    .cloned()
                {
                    let mut t_rec: TenantRecord = serde_json::from_str(&t_exp_json)?;
                    t_rec.subscription_active = true;
                    t_rec.assigned_slot_id = Some(slot.slot_id.clone());
                    t_rec.assigned_package_tier = Some(slot.tier);
                    let mut t_item = HashMap::new();
                    t_item.insert("pk".into(), AttributeValue::S(t_pk));
                    t_item.insert("sk".into(), AttributeValue::S("META".to_string()));
                    t_item.insert(
                        "record_json".into(),
                        AttributeValue::S(serde_json::to_string(&t_rec)?),
                    );
                    tx_items.push(
                        TransactWriteItem::builder()
                            .put(
                                Put::builder()
                                    .table_name(&self.table_name)
                                    .set_item(Some(t_item))
                                    .condition_expression(
                                        "attribute_exists(pk) AND record_json = :expected_json",
                                    )
                                    .expression_attribute_values(
                                        ":expected_json",
                                        AttributeValue::S(t_exp_json),
                                    )
                                    .build()?,
                            )
                            .build(),
                    );
                    updated_tenant = true;
                }
            }

            match self
                .client
                .transact_write_items()
                .set_transact_items(Some(tx_items))
                .send()
                .await
            {
                Ok(_) => {
                    self.bump_control_version_best_effort(ControlVersionBump {
                        tenants: updated_tenant,
                        accounts: true,
                        ..ControlVersionBump::default()
                    })
                    .await;
                    let mut unsealed = if let Some(c) = &self.secrets_cipher {
                        c.unseal_account_record(&updated)?
                    } else {
                        updated
                    };
                    if let Some(live_bal) = self.load_balance_item(account_id, true).await? {
                        unsealed.prepaid_microcents = live_bal;
                    }
                    return Ok(StripeApplyOutcome::Applied(unsealed));
                }
                Err(sdk_err) => {
                    if let Some(
                        aws_sdk_dynamodb::operation::transact_write_items::TransactWriteItemsError::TransactionCanceledException(tce),
                    ) = sdk_err.as_service_error()
                    {
                        let reasons = tce.cancellation_reasons();
                        if reasons
                            .first()
                            .and_then(|r| r.code())
                            .map(|c| c == "ConditionalCheckFailed")
                            .unwrap_or(false)
                        {
                            return Ok(StripeApplyOutcome::Duplicate);
                        }
                        if reasons
                            .iter()
                            .skip(1)
                            .any(|r| r.code() == Some("ConditionalCheckFailed"))
                            && attempt + 1 < MAX_CAS_RETRIES
                        {
                            cas_backoff_sleep(attempt).await;
                            continue;
                        }
                    }
                    return Err(sdk_err).context("apply_stripe_packages_atomic failed");
                }
            }
        }
        anyhow::bail!("apply_stripe_packages_atomic exceeded CAS retries for {account_id}")
    }

    /// Atomically handles `customer.subscription.updated` webhooks (renewal extension,
    /// scheduled period-end downgrade application, `cancel_at_period_end`, and status changes),
    /// strictly preserving `BaseLegacy` slots without auto-converting them.
    #[allow(clippy::too_many_arguments)]
    pub async fn update_stripe_subscription_atomic(
        &self,
        event_id: &str,
        account_id: &str,
        subscription_id: &str,
        stripe_status: &str,
        current_period_end: Option<u64>,
        cancel_at_period_end: bool,
        grace_days: u64,
        ttl_epoch_s: u64,
    ) -> Result<StripeApplyOutcome> {
        const MAX_CAS_RETRIES: usize = 12;
        let acc_pk = format!("ACCOUNT#{account_id}");
        let evt_pk = format!("STRIPE_EVENT#{event_id}");
        let now_s = now_epoch_s();

        for attempt in 0..MAX_CAS_RETRIES {
            let out = self
                .client
                .get_item()
                .table_name(&self.table_name)
                .key("pk", AttributeValue::S(acc_pk.clone()))
                .key("sk", AttributeValue::S("ACCOUNT".to_string()))
                .consistent_read(true)
                .send()
                .await?;
            let Some(row) = out.item() else {
                return Ok(StripeApplyOutcome::AccountNotFound);
            };
            let Some(Ok(expected_json)) = row.get("record_json").map(|v| v.as_s()) else {
                return Ok(StripeApplyOutcome::AccountNotFound);
            };
            let expected_json = expected_json.clone();
            let mut updated: AccountRecord = serde_json::from_str(&expected_json)?;
            for slot in &mut updated.package_slots {
                if slot.stripe_subscription_id.as_deref() != Some(subscription_id) {
                    continue;
                }
                slot.cancel_at_period_end = cancel_at_period_end;
                if let Some(cpe) = current_period_end {
                    let rolled_over = cpe > slot.paid_through_epoch_s && slot.paid_through_epoch_s > 0;
                    slot.paid_through_epoch_s = cpe;
                    slot.grace_until_epoch_s =
                        cpe.saturating_add(grace_days.saturating_mul(solid_hosted_common::SECONDS_PER_DAY));
                    // Apply scheduled period-end downgrade ONLY when the new period actually starts
                    // (and never auto-convert BaseLegacy unless explicitly scheduled).
                    if rolled_over {
                        if let Some(next_tier) = slot.scheduled_downgrade_tier.take() {
                            slot.tier = next_tier;
                        }
                    }
                }
                slot.status = match stripe_status {
                    "active" | "trialing" => SlotStatus::Active,
                    "past_due" | "unpaid" => SlotStatus::Grace,
                    "canceled" | "incomplete_expired" => SlotStatus::Cancelled,
                    _ => slot.status,
                };
            }
            updated.sync_paid_app_slots_counter(now_s);
            let new_json = serde_json::to_string(&updated)?;
            let mut evt_item = HashMap::new();
            evt_item.insert("pk".into(), AttributeValue::S(evt_pk.clone()));
            evt_item.insert("sk".into(), AttributeValue::S("EVENT".to_string()));
            evt_item.insert("account_id".into(), AttributeValue::S(account_id.to_string()));
            evt_item.insert("ttl_epoch_s".into(), AttributeValue::N(ttl_epoch_s.to_string()));
            let mut acc_item = HashMap::new();
            acc_item.insert("pk".into(), AttributeValue::S(acc_pk.clone()));
            acc_item.insert("sk".into(), AttributeValue::S("ACCOUNT".to_string()));
            acc_item.insert("record_json".into(), AttributeValue::S(new_json));
            let tx_items = vec![
                TransactWriteItem::builder()
                    .put(
                        Put::builder()
                            .table_name(&self.table_name)
                            .set_item(Some(evt_item))
                            .condition_expression("attribute_not_exists(pk)")
                            .build()?,
                    )
                    .build(),
                TransactWriteItem::builder()
                    .put(
                        Put::builder()
                            .table_name(&self.table_name)
                            .set_item(Some(acc_item))
                            .condition_expression(
                                "attribute_exists(pk) AND record_json = :expected_json",
                            )
                            .expression_attribute_values(
                                ":expected_json",
                                AttributeValue::S(expected_json),
                            )
                            .build()?,
                    )
                    .build(),
            ];
            match self
                .client
                .transact_write_items()
                .set_transact_items(Some(tx_items))
                .send()
                .await
            {
                Ok(_) => {
                    self.bump_control_version_best_effort(ControlVersionBump::accounts())
                        .await;
                    let mut unsealed = if let Some(c) = &self.secrets_cipher {
                        c.unseal_account_record(&updated)?
                    } else {
                        updated
                    };
                    if let Some(live_bal) = self.load_balance_item(account_id, true).await? {
                        unsealed.prepaid_microcents = live_bal;
                    }
                    return Ok(StripeApplyOutcome::Applied(unsealed));
                }
                Err(sdk_err) => {
                    if let Some(
                        aws_sdk_dynamodb::operation::transact_write_items::TransactWriteItemsError::TransactionCanceledException(tce),
                    ) = sdk_err.as_service_error()
                    {
                        let reasons = tce.cancellation_reasons();
                        if reasons
                            .first()
                            .and_then(|r| r.code())
                            .map(|c| c == "ConditionalCheckFailed")
                            .unwrap_or(false)
                        {
                            return Ok(StripeApplyOutcome::Duplicate);
                        }
                        if reasons
                            .get(1)
                            .and_then(|r| r.code())
                            .map(|c| c == "ConditionalCheckFailed")
                            .unwrap_or(false)
                            && attempt + 1 < MAX_CAS_RETRIES
                        {
                            cas_backoff_sleep(attempt).await;
                            continue;
                        }
                    }
                    return Err(sdk_err).context("update_stripe_subscription_atomic failed");
                }
            }
        }
        anyhow::bail!("update_stripe_subscription_atomic exceeded CAS retries for {account_id}")
    }

    /// Permanently records a privacy-conscious salted SHA-256 anti-duplicate-trial claim.
    /// Returns `Ok(true)` if newly claimed, `Ok(false)` if already claimed.
    pub async fn claim_trial_unique(&self, rec: &TrialClaimRecord) -> Result<bool> {
        let res = self
            .client
            .put_item()
            .table_name(&self.table_name)
            .item("pk", AttributeValue::S(format!("TRIAL_CLAIM#{}", rec.claim_hash)))
            .item("sk", AttributeValue::S("TRIAL_CLAIM".to_string()))
            .item("record_json", AttributeValue::S(serde_json::to_string(rec)?))
            .condition_expression("attribute_not_exists(pk)")
            .send()
            .await;
        match res {
            Ok(_) => Ok(true),
            Err(e) if is_conditional_check_failed(&e) => Ok(false),
            Err(e) => Err(e).context("control-plane claim_trial_unique failed"),
        }
    }

    pub async fn has_trial_claim(&self, claim_hash: &str) -> Result<bool> {
        let out = self
            .client
            .get_item()
            .table_name(&self.table_name)
            .consistent_read(true)
            .key("pk", AttributeValue::S(format!("TRIAL_CLAIM#{claim_hash}")))
            .key("sk", AttributeValue::S("TRIAL_CLAIM".to_string()))
            .send()
            .await
            .context("control-plane has_trial_claim failed")?;
        Ok(out.item().is_some())
    }

    /// Atomically checks and increments the daily IP signup rate-limit counter (`TRIAL_IP#<day>#<hash>`).
    pub async fn try_consume_ip_signup_atomic(
        &self,
        day_bucket: u64,
        ip_hash: &str,
        max_per_day: usize,
        ttl_epoch_s: u64,
    ) -> Result<bool> {
        if max_per_day == 0 {
            return Ok(false);
        }
        let pk = format!("TRIAL_IP#{day_bucket}#{ip_hash}");
        let res = self
            .client
            .update_item()
            .table_name(&self.table_name)
            .key("pk", AttributeValue::S(pk))
            .key("sk", AttributeValue::S("RATE".to_string()))
            .update_expression("SET ttl_epoch_s = :ttl ADD signup_count :one")
            .condition_expression("attribute_not_exists(signup_count) OR signup_count < :max")
            .expression_attribute_values(":one", AttributeValue::N("1".to_string()))
            .expression_attribute_values(":max", AttributeValue::N(max_per_day.to_string()))
            .expression_attribute_values(":ttl", AttributeValue::N(ttl_epoch_s.to_string()))
            .send()
            .await;
        match res {
            Ok(_) => Ok(true),
            Err(e) if is_conditional_check_failed(&e) => Ok(false),
            Err(e) => Err(e).context("control-plane try_consume_ip_signup_atomic failed"),
        }
    }

    /// Persists an org billing/slot/trial audit event (`PK = AUDIT#<org_id>`, 90-day TTL).
    pub async fn save_audit_event(&self, ev: &OrgAuditEvent) -> Result<()> {
        let ttl = ev
            .timestamp_epoch_s
            .saturating_add(90 * solid_hosted_common::SECONDS_PER_DAY);
        self.client
            .put_item()
            .table_name(&self.table_name)
            .item("pk", AttributeValue::S(format!("AUDIT#{}", ev.org_id)))
            .item(
                "sk",
                AttributeValue::S(format!("TS#{}#{}", ev.timestamp_epoch_s, ev.event_id)),
            )
            .item("record_json", AttributeValue::S(serde_json::to_string(ev)?))
            .item("ttl_epoch_s", AttributeValue::N(ttl.to_string()))
            .send()
            .await
            .context("control-plane save_audit_event failed")?;
        Ok(())
    }

    /// Atomically claims a Stripe webhook event ID across all ECS replicas (`SOLID-013`).
    /// Returns `Ok(true)` if newly claimed, `Ok(false)` if already processed on ANY replica.
    pub async fn claim_stripe_event_atomic(
        &self,
        event_id: &str,
        ttl_epoch_s: u64,
    ) -> Result<bool> {
        let res = self
            .client
            .put_item()
            .table_name(&self.table_name)
            .item("pk", AttributeValue::S(format!("STRIPE_EVENT#{event_id}")))
            .item("sk", AttributeValue::S("EVENT".to_string()))
            .item("ttl_epoch_s", AttributeValue::N(ttl_epoch_s.to_string()))
            .condition_expression("attribute_not_exists(pk)")
            .send()
            .await;
        match res {
            Ok(_) => Ok(true),
            Err(e) if is_conditional_check_failed(&e) => Ok(false),
            Err(e) => Err(e).context("control-plane claim_stripe_event_atomic failed"),
        }
    }

    /// Atomically consumes a deploy upload ticket nonce across all ECS replicas (`SOLID-019`).
    /// Returns `Ok(true)` if newly consumed, `Ok(false)` if already used on ANY replica.
    pub async fn consume_upload_ticket_atomic(
        &self,
        nonce: &str,
        expires_at_epoch_s: u64,
    ) -> Result<bool> {
        let res = self
            .client
            .put_item()
            .table_name(&self.table_name)
            .item("pk", AttributeValue::S(format!("UPLOAD_TICKET#{nonce}")))
            .item("sk", AttributeValue::S("USED".to_string()))
            .item(
                "ttl_epoch_s",
                AttributeValue::N(expires_at_epoch_s.saturating_add(300).to_string()),
            )
            .condition_expression("attribute_not_exists(pk)")
            .send()
            .await;
        match res {
            Ok(_) => Ok(true),
            Err(e) if is_conditional_check_failed(&e) => Ok(false),
            Err(e) => Err(e).context("control-plane consume_upload_ticket_atomic failed"),
        }
    }

    pub async fn delete_credential(&self, cred_id: &str) -> Result<()> {
        self.client
            .delete_item()
            .table_name(&self.table_name)
            .key("pk", AttributeValue::S(format!("CRED#{cred_id}")))
            .key("sk", AttributeValue::S("CRED".to_string()))
            .send()
            .await
            .with_context(|| format!("control-plane delete_credential CRED#{cred_id} failed"))?;
        self.bump_control_version_best_effort(ControlVersionBump::accounts())
            .await;
        Ok(())
    }

    fn compute_mcp_token_ttl(tok: &McpTokenRecord) -> u64 {
        if tok.revoked {
            let short_ttl = now_epoch_s().saturating_add(REVOKED_MCP_TOKEN_TTL_SECS);
            if tok.expires_at_epoch_s > 0 {
                tok.expires_at_epoch_s.min(short_ttl)
            } else {
                short_ttl
            }
        } else {
            let inactive_ttl = tok.inactive_expires_at().max(0) as u64;
            match (tok.expires_at_epoch_s > 0, inactive_ttl > 0) {
                (true, true) => tok.expires_at_epoch_s.min(inactive_ttl),
                (true, false) => tok.expires_at_epoch_s,
                (false, true) => inactive_ttl,
                (false, false) => now_epoch_s().saturating_add(DEFAULT_MCP_TOKEN_TTL_SECS),
            }
        }
    }

    pub async fn save_mcp_token(&self, tok: &McpTokenRecord) -> Result<()> {
        let pk = format!("MCPTOKEN#{}", tok.token_sha256);
        let ttl = Self::compute_mcp_token_ttl(tok);
        self.save_json_item_with_ttl(&pk, "MCPTOKEN", tok, ttl)
            .await?;
        self.bump_control_version_best_effort(ControlVersionBump::accounts())
            .await;
        Ok(())
    }

    /// Persists a throttled `last_used_at` touch and refreshed inactivity DynamoDB TTL
    /// without bumping `CONTROL#VERSION` (avoids replica sync churn on passive auth reads).
    pub async fn save_mcp_token_touch(&self, tok: &McpTokenRecord) -> Result<()> {
        let pk = format!("MCPTOKEN#{}", tok.token_sha256);
        let ttl = Self::compute_mcp_token_ttl(tok);
        self.save_json_item_with_ttl(&pk, "MCPTOKEN", tok, ttl)
            .await?;
        Ok(())
    }

    async fn delete_mcp_token_no_bump(&self, token_sha256: &str) -> Result<()> {
        self.client
            .delete_item()
            .table_name(&self.table_name)
            .key("pk", AttributeValue::S(format!("MCPTOKEN#{token_sha256}")))
            .key("sk", AttributeValue::S("MCPTOKEN".to_string()))
            .send()
            .await
            .with_context(|| {
                format!("control-plane delete_mcp_token MCPTOKEN#{token_sha256} failed")
            })?;
        Ok(())
    }

    /// Permanently removes an expired or inactive `MCPTOKEN#` record and bumps `CONTROL#VERSION`.
    pub async fn delete_mcp_token(&self, token_sha256: &str) -> Result<()> {
        self.delete_mcp_token_no_bump(token_sha256).await?;
        self.bump_control_version_best_effort(ControlVersionBump::accounts())
            .await;
        Ok(())
    }

    /// Permanently removes a dynamically registered `OAUTH_CLIENT#` record.
    pub async fn delete_oauth_client(&self, client_id: &str) -> Result<()> {
        self.client
            .delete_item()
            .table_name(&self.table_name)
            .key("pk", AttributeValue::S(format!("OAUTH_CLIENT#{client_id}")))
            .key("sk", AttributeValue::S("OAUTH_CLIENT".to_string()))
            .send()
            .await
            .with_context(|| {
                format!("control-plane delete_oauth_client OAUTH_CLIENT#{client_id} failed")
            })?;
        Ok(())
    }

    /// Sweeps DynamoDB `MCPTOKEN#` and `OAUTH_CLIENT#` records inactive for >= 90 days at `now_s`.
    /// Bumps `CONTROL#VERSION` (accounts) ONLY when at least one expired token or client was removed.
    /// Returns `(removed_tokens, removed_clients, removed_token_hashes, removed_client_ids)`.
    pub async fn purge_inactive_connections_and_clients(
        &self,
        now_s: u64,
    ) -> Result<(usize, usize, Vec<String>, Vec<String>)> {
        let token_rows = self
            .query_items_by_sk_or_scan(
                "MCPTOKEN",
                Some("MCPTOKEN#"),
                "control-plane scan MCPTOKEN# for inactivity cleanup failed",
            )
            .await?;
        let mut removed_hashes = Vec::new();
        let mut active_clients: std::collections::HashSet<String> = std::collections::HashSet::new();
        for row in token_rows {
            let Some(Ok(json)) = row.get("record_json").map(|v| v.as_s()) else {
                continue;
            };
            let Ok(tok) = serde_json::from_str::<McpTokenRecord>(json) else {
                continue;
            };
            if tok.is_inactive_expired(now_s) {
                self.delete_mcp_token_no_bump(&tok.token_sha256).await?;
                removed_hashes.push(tok.token_sha256);
            } else if !tok.revoked
                && (tok.expires_at_epoch_s == 0 || now_s < tok.expires_at_epoch_s)
            {
                if let Some(cid) = tok.bound_client_id {
                    active_clients.insert(cid);
                }
            }
        }

        let client_rows = self
            .query_items_by_sk_or_scan(
                "OAUTH_CLIENT",
                Some("OAUTH_CLIENT#"),
                "control-plane scan OAUTH_CLIENT# for inactivity cleanup failed",
            )
            .await?;
        let mut removed_clients = Vec::new();
        for row in client_rows {
            let Some(Ok(json)) = row.get("record_json").map(|v| v.as_s()) else {
                continue;
            };
            let Ok(val) = serde_json::from_str::<serde_json::Value>(json) else {
                continue;
            };
            let Some(cid) = val.get("client_id").and_then(|v| v.as_str()) else {
                continue;
            };
            let created_at = val
                .get("created_at_epoch_s")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as i64;
            let last_used = val
                .get("last_used_at")
                .and_then(|v| v.as_i64())
                .unwrap_or(created_at);
            let inactive_expired = (now_s as i64).saturating_sub(last_used)
                >= solid_hosted_common::INACTIVE_CONNECTION_TTL_SECS;
            let hard_exp = val
                .get("expires_at_epoch_s")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let expired = inactive_expired || (hard_exp > 0 && now_s >= hard_exp);
            if expired && !active_clients.contains(cid) {
                self.delete_oauth_client(cid).await?;
                removed_clients.push(cid.to_string());
            }
        }

        let removed_tok_count = removed_hashes.len();
        let removed_cli_count = removed_clients.len();
        if removed_tok_count > 0 || removed_cli_count > 0 {
            self.bump_control_version_best_effort(ControlVersionBump::accounts())
                .await;
        }
        Ok((
            removed_tok_count,
            removed_cli_count,
            removed_hashes,
            removed_clients,
        ))
    }

    pub async fn save_session(&self, sess: &SessionRecord) -> Result<()> {
        let pk = format!("SESSION#{}", sess.token_sha256);
        let ttl = if sess.expires_at_epoch_s > 0 {
            sess.expires_at_epoch_s
        } else {
            now_epoch_s().saturating_add(DEFAULT_SESSION_TTL_SECS)
        };
        self.save_json_item_with_ttl(&pk, "SESSION", sess, ttl)
            .await?;
        self.bump_control_version_best_effort(ControlVersionBump::accounts())
            .await;
        Ok(())
    }

    async fn delete_session_no_bump(&self, token_sha256: &str) -> Result<()> {
        self.client
            .delete_item()
            .table_name(&self.table_name)
            .key("pk", AttributeValue::S(format!("SESSION#{token_sha256}")))
            .key("sk", AttributeValue::S("SESSION".to_string()))
            .send()
            .await
            .with_context(|| {
                format!("control-plane delete_session SESSION#{token_sha256} failed")
            })?;
        Ok(())
    }

    /// Deletes all DynamoDB `SESSION#` records belonging to `user_id` (`SOLID-005`).
    pub async fn delete_sessions_for_user(&self, user_id: &str) -> Result<usize> {
        let rows = self
            .query_items_by_sk_or_scan(
                "SESSION",
                Some("SESSION#"),
                "control-plane scan sessions for revocation failed",
            )
            .await?;
        let mut deleted = 0usize;
        for row in rows {
            let Some(Ok(json)) = row.get("record_json").map(|v| v.as_s()) else {
                continue;
            };
            if let Ok(sess) = serde_json::from_str::<SessionRecord>(json) {
                if sess.user_id == user_id {
                    self.delete_session_no_bump(&sess.token_sha256).await?;
                    deleted += 1;
                }
            }
        }
        if deleted > 0 {
            self.bump_control_version_best_effort(ControlVersionBump::accounts())
                .await;
        }
        Ok(deleted)
    }

    pub async fn delete_session(&self, token_sha256: &str) -> Result<()> {
        self.delete_session_no_bump(token_sha256).await?;
        self.bump_control_version_best_effort(ControlVersionBump::accounts())
            .await;
        Ok(())
    }

    pub async fn save_json_item<T: serde::Serialize>(&self, pk: &str, sk: &str, val: &T) -> Result<()> {
        self.put_meta(pk, sk, val).await
    }

    /// Stores a JSON item with a DynamoDB TTL epoch-seconds attribute (`ttl_epoch_s`) for automatic expiry.
    pub async fn save_json_item_with_ttl<T: serde::Serialize>(
        &self,
        pk: &str,
        sk: &str,
        val: &T,
        ttl_epoch_s: u64,
    ) -> Result<()> {
        self.client
            .put_item()
            .table_name(&self.table_name)
            .item("pk", AttributeValue::S(pk.to_string()))
            .item("sk", AttributeValue::S(sk.to_string()))
            .item("record_json", AttributeValue::S(serde_json::to_string(val)?))
            .item("ttl_epoch_s", AttributeValue::N(ttl_epoch_s.to_string()))
            .send()
            .await
            .with_context(|| format!("control-plane save_json_item_with_ttl {pk}/{sk} failed"))?;
        Ok(())
    }

    /// Conditionally stores a JSON item with TTL only if `pk` does not already exist
    /// (`attribute_not_exists(pk)`). Returns `Ok(true)` if inserted or `Ok(false)` if already present.
    pub async fn save_json_item_if_absent_with_ttl<T: serde::Serialize>(
        &self,
        pk: &str,
        sk: &str,
        val: &T,
        ttl_epoch_s: u64,
    ) -> Result<bool> {
        let res = self
            .client
            .put_item()
            .table_name(&self.table_name)
            .item("pk", AttributeValue::S(pk.to_string()))
            .item("sk", AttributeValue::S(sk.to_string()))
            .item("record_json", AttributeValue::S(serde_json::to_string(val)?))
            .item("ttl_epoch_s", AttributeValue::N(ttl_epoch_s.to_string()))
            .condition_expression("attribute_not_exists(pk)")
            .send()
            .await;
        match res {
            Ok(_) => Ok(true),
            Err(e) if is_conditional_check_failed(&e) => Ok(false),
            Err(e) => Err(e).with_context(|| {
                format!("control-plane save_json_item_if_absent_with_ttl {pk}/{sk} failed")
            }),
        }
    }

    /// Atomically deletes and returns a single-use item via DynamoDB conditional `DeleteItem`
    /// (`attribute_exists(pk)`, `ReturnValue::AllOld`). Guarantees single-use across all ECS
    /// replicas for OAuth authorization codes (`SOLID-002`) and WebAuthn challenges (`SOLID-012`).
    pub async fn consume_json_item_atomic<T: serde::de::DeserializeOwned>(
        &self,
        pk: &str,
        sk: &str,
    ) -> Result<Option<T>> {
        let res = self
            .client
            .delete_item()
            .table_name(&self.table_name)
            .key("pk", AttributeValue::S(pk.to_string()))
            .key("sk", AttributeValue::S(sk.to_string()))
            .condition_expression("attribute_exists(pk)")
            .return_values(ReturnValue::AllOld)
            .send()
            .await;
        match res {
            Ok(out) => {
                let Some(attrs) = out.attributes() else {
                    return Ok(None);
                };
                let Some(Ok(json)) = attrs.get("record_json").map(|v| v.as_s()) else {
                    return Ok(None);
                };
                Ok(Some(serde_json::from_str::<T>(json)?))
            }
            Err(e) if is_conditional_check_failed(&e) => Ok(None),
            Err(e) => Err(e)
                .with_context(|| format!("control-plane consume_json_item_atomic {pk}/{sk} failed")),
        }
    }

    pub async fn delete_json_item(&self, pk: &str, sk: &str) -> Result<()> {
        self.client
            .delete_item()
            .table_name(&self.table_name)
            .key("pk", AttributeValue::S(pk.to_string()))
            .key("sk", AttributeValue::S(sk.to_string()))
            .send()
            .await
            .with_context(|| format!("control-plane delete_json_item {pk}/{sk} failed"))?;
        Ok(())
    }

    pub async fn load_json_item<T: serde::de::DeserializeOwned>(
        &self,
        pk: &str,
        sk: &str,
    ) -> Result<Option<T>> {
        let out = self
            .client
            .get_item()
            .table_name(&self.table_name)
            .key("pk", AttributeValue::S(pk.to_string()))
            .key("sk", AttributeValue::S(sk.to_string()))
            .send()
            .await
            .with_context(|| format!("control-plane load_json_item {pk}/{sk} failed"))?;
        let Some(row) = out.item() else {
            return Ok(None);
        };
        let Some(Ok(json)) = row.get("record_json").map(|v| v.as_s()) else {
            return Ok(None);
        };
        Ok(Some(serde_json::from_str::<T>(json)?))
    }

    /// Strongly consistent (`consistent_read(true)`) `GetItem` lookup on the primary table (`SOLID-003`).
    pub async fn load_json_item_consistent<T: serde::de::DeserializeOwned>(
        &self,
        pk: &str,
        sk: &str,
    ) -> Result<Option<T>> {
        let out = self
            .client
            .get_item()
            .table_name(&self.table_name)
            .consistent_read(true)
            .key("pk", AttributeValue::S(pk.to_string()))
            .key("sk", AttributeValue::S(sk.to_string()))
            .send()
            .await
            .with_context(|| format!("control-plane load_json_item_consistent {pk}/{sk} failed"))?;
        let Some(row) = out.item() else {
            return Ok(None);
        };
        let Some(Ok(json)) = row.get("record_json").map(|v| v.as_s()) else {
            return Ok(None);
        };
        Ok(Some(serde_json::from_str::<T>(json)?))
    }

    async fn put_meta<T: serde::Serialize>(&self, pk: &str, sk: &str, val: &T) -> Result<()> {
        self.client
            .put_item()
            .table_name(&self.table_name)
            .item("pk", AttributeValue::S(pk.to_string()))
            .item("sk", AttributeValue::S(sk.to_string()))
            .item("record_json", AttributeValue::S(serde_json::to_string(val)?))
            .send()
            .await
            .with_context(|| format!("control-plane put_meta {pk}/{sk} failed"))?;
        Ok(())
    }

    /// Strongly consistent (`consistent_read(true)`) O(1) `GetItem` lookup for an MCP bearer
    /// token plus its owning user & organisation (`SOLID-003`).
    /// Evicts local cache entries immediately if deleted in DynamoDB.
    pub async fn load_mcp_token_into_store(
        &self,
        token_sha256: &str,
        store: &AccountStore,
    ) -> Result<bool> {
        let Some(tok) = self
            .load_json_item_consistent::<McpTokenRecord>(
                &format!("MCPTOKEN#{token_sha256}"),
                "MCPTOKEN",
            )
            .await?
        else {
            store.remove_mcp_token(token_sha256);
            return Ok(false);
        };
        let org_id = tok.account_id.clone();
        let user_id = tok.user_id.clone();
        let Some(user) = self.load_user_consistent(&user_id).await? else {
            store.remove_user(&user_id);
            store.remove_mcp_token(token_sha256);
            return Ok(false);
        };
        let Some(org) = self.load_account_consistent(&org_id).await? else {
            store.remove_account(&org_id);
            store.remove_mcp_token(token_sha256);
            return Ok(false);
        };
        store.upsert_account(org);
        store.upsert_user(user);
        store.upsert_mcp_token(tok);
        Ok(true)
    }

    /// Strongly consistent (`consistent_read(true)`) O(1) `GetItem` lookup for a Passkey
    /// session plus its owning user & organisation (`SOLID-003`).
    /// Evicts local cache entries immediately if logged out / deleted in DynamoDB.
    pub async fn load_session_into_store(
        &self,
        token_sha256: &str,
        store: &AccountStore,
    ) -> Result<bool> {
        let Some(sess) = self
            .load_json_item_consistent::<SessionRecord>(
                &format!("SESSION#{token_sha256}"),
                "SESSION",
            )
            .await?
        else {
            store.remove_session(token_sha256);
            return Ok(false);
        };
        let org_id = sess.org_id.clone();
        let user_id = sess.user_id.clone();
        let Some(user) = self.load_user_consistent(&user_id).await? else {
            store.remove_user(&user_id);
            store.remove_session(token_sha256);
            return Ok(false);
        };
        let Some(org) = self.load_account_consistent(&org_id).await? else {
            store.remove_account(&org_id);
            store.remove_session(token_sha256);
            return Ok(false);
        };
        store.upsert_account(org);
        store.upsert_user(user);
        store.insert_session(sess);
        Ok(true)
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_hydrated_account_row(
        &self,
        row: &HashMap<String, AttributeValue>,
        now: u64,
        accounts: &mut HashMap<String, AccountRecord>,
        balances: &mut HashMap<String, u64>,
        users: &mut HashMap<String, OrgUser>,
        invites: &mut HashMap<String, PasskeyInvite>,
        credentials: &mut HashMap<String, PasskeyCredential>,
        sessions: &mut HashMap<String, SessionRecord>,
        mcp_tokens: &mut HashMap<String, McpTokenRecord>,
    ) {
        let sk = row.get("sk").and_then(|v| v.as_s().ok()).map(|s| s.as_str());
        if sk == Some(BALANCE_SK) {
            if let Some(acc_id) = row
                .get("pk")
                .and_then(|v| v.as_s().ok())
                .and_then(|pk| pk.strip_prefix("BALANCE#"))
            {
                balances.insert(acc_id.to_string(), parse_u64_attr(row, "prepaid_microcents"));
            }
            return;
        }
        let Some(Ok(json)) = row.get("record_json").map(|v| v.as_s()) else {
            return;
        };
        match sk {
            Some("ACCOUNT") => {
                if let Ok(rec) = self.deserialize_account(json) {
                    accounts.insert(rec.account_id.clone(), rec);
                }
            }
            Some("USER") => {
                if let Ok(rec) = serde_json::from_str::<OrgUser>(json) {
                    users.insert(rec.user_id.clone(), rec);
                }
            }
            Some("INVITE") => {
                if let Ok(rec) = serde_json::from_str::<PasskeyInvite>(json) {
                    invites.insert(rec.token.clone(), rec);
                }
            }
            Some("CRED") => {
                if let Ok(rec) = serde_json::from_str::<PasskeyCredential>(json) {
                    credentials.insert(rec.credential_id.clone(), rec);
                }
            }
            Some("MCPTOKEN") => {
                if let Ok(rec) = serde_json::from_str::<McpTokenRecord>(json) {
                    if rec.expires_at_epoch_s > now && !rec.is_inactive_expired(now) {
                        mcp_tokens.insert(rec.token_sha256.clone(), rec);
                    }
                }
            }
            Some("SESSION") => {
                if let Ok(rec) = serde_json::from_str::<SessionRecord>(json) {
                    if rec.expires_at_epoch_s > now {
                        sessions.insert(rec.token_sha256.clone(), rec);
                    }
                }
            }
            _ => {}
        }
    }

    /// Loads all Organisations, Balances, Users, Invites, Passkey Credentials, Sessions, and MCP
    /// tokens via targeted eventually-consistent `sk-pk-index` GSI queries (falling back to a single
    /// eventually-consistent filtered `Scan` if `sk-pk-index` is unavailable), overlays every
    /// authoritative `BALANCE#<account_id>.prepaid_microcents` onto its `AccountRecord`, and
    /// performs **atomic snapshot reconciliation** (`SOLID-003`) so deleted rows are evicted from RAM.
    pub async fn hydrate_account_store(&self, store: &AccountStore) -> Result<()> {
        const ACCOUNT_PARTITIONS: [(&str, &str); 7] = [
            ("ACCOUNT", "ACCOUNT#"),
            (BALANCE_SK, "BALANCE#"),
            ("USER", "USER#"),
            ("INVITE", "INVITE#"),
            ("CRED", "CRED#"),
            ("MCPTOKEN", "MCPTOKEN#"),
            ("SESSION", "SESSION#"),
        ];

        let now = now_epoch_s();
        let mut accounts = HashMap::new();
        let mut balances = HashMap::new();
        let mut users = HashMap::new();
        let mut invites = HashMap::new();
        let mut credentials = HashMap::new();
        let mut sessions = HashMap::new();
        let mut mcp_tokens = HashMap::new();

        let mut gsi_rows: Vec<HashMap<String, AttributeValue>> = Vec::new();
        let mut used_gsi = true;
        for (sk, pk_prefix) in ACCOUNT_PARTITIONS {
            match self.try_query_items_by_sk_via_gsi(sk, Some(pk_prefix)).await? {
                Some(rows) => gsi_rows.extend(rows),
                None => {
                    used_gsi = false;
                    break;
                }
            }
        }
        if used_gsi {
            for row in &gsi_rows {
                self.collect_hydrated_account_row(
                    row,
                    now,
                    &mut accounts,
                    &mut balances,
                    &mut users,
                    &mut invites,
                    &mut credentials,
                    &mut sessions,
                    &mut mcp_tokens,
                );
            }
            for (acc_id, bal) in balances {
                if let Some(acc) = accounts.get_mut(&acc_id) {
                    acc.prepaid_microcents = bal;
                }
            }
            store.reconcile_snapshot(
                accounts,
                users,
                invites,
                credentials,
                sessions,
                mcp_tokens,
            );
            return Ok(());
        }

        // Fallback when `sk-pk-index` is not yet active: use a single eventually-consistent scan.
        let mut last_key: Option<HashMap<String, AttributeValue>> = None;
        loop {
            let mut req = self
                .client
                .scan()
                .table_name(&self.table_name)
                .consistent_read(false)
                .filter_expression("sk IN (:a, :b, :u, :i, :c, :m, :s)")
                .expression_attribute_values(":a", AttributeValue::S("ACCOUNT".to_string()))
                .expression_attribute_values(":b", AttributeValue::S(BALANCE_SK.to_string()))
                .expression_attribute_values(":u", AttributeValue::S("USER".to_string()))
                .expression_attribute_values(":i", AttributeValue::S("INVITE".to_string()))
                .expression_attribute_values(":c", AttributeValue::S("CRED".to_string()))
                .expression_attribute_values(":m", AttributeValue::S("MCPTOKEN".to_string()))
                .expression_attribute_values(":s", AttributeValue::S("SESSION".to_string()));
            if let Some(lek) = last_key {
                req = req.set_exclusive_start_key(Some(lek));
            }
            let out = req
                .send()
                .await
                .context("control-plane hydrate_account_store failed")?;
            for row in out.items() {
                self.collect_hydrated_account_row(
                    row,
                    now,
                    &mut accounts,
                    &mut balances,
                    &mut users,
                    &mut invites,
                    &mut credentials,
                    &mut sessions,
                    &mut mcp_tokens,
                );
            }
            match out.last_evaluated_key() {
                Some(lek) if !lek.is_empty() => last_key = Some(lek.clone()),
                _ => break,
            }
        }
        for (acc_id, bal) in balances {
            if let Some(acc) = accounts.get_mut(&acc_id) {
                acc.prepaid_microcents = bal;
            }
        }
        store.reconcile_snapshot(
            accounts,
            users,
            invites,
            credentials,
            sessions,
            mcp_tokens,
        );
        Ok(())
    }

    /// Registers or refreshes a `solid-daemon` ECS replica's private VPC URL in the
    /// cross-replica WebSocket mesh registry (`pk = "WS_MESH#PEERS"`, `sk = replica_id`)
    /// with a 5-minute TTL so dead Spot tasks are reaped automatically.
    pub async fn upsert_ws_mesh_peer(
        &self,
        replica_id: &str,
        peer_url: &str,
        updated_at_ms: u64,
    ) -> Result<()> {
        let ttl_epoch_s = (updated_at_ms / 1000).saturating_add(WS_MESH_PEER_TTL_SECS);
        self.client
            .put_item()
            .table_name(&self.table_name)
            .item("pk", AttributeValue::S("WS_MESH#PEERS".to_string()))
            .item("sk", AttributeValue::S(replica_id.to_string()))
            .item("peer_url", AttributeValue::S(peer_url.to_string()))
            .item("updated_at_ms", AttributeValue::N(updated_at_ms.to_string()))
            .item("ttl_epoch_s", AttributeValue::N(ttl_epoch_s.to_string()))
            .send()
            .await
            .context("control-plane upsert_ws_mesh_peer failed")?;
        Ok(())
    }

    /// Removes a draining `solid-daemon` replica from the WebSocket mesh registry.
    pub async fn delete_ws_mesh_peer(&self, replica_id: &str) -> Result<()> {
        self.client
            .delete_item()
            .table_name(&self.table_name)
            .key("pk", AttributeValue::S("WS_MESH#PEERS".to_string()))
            .key("sk", AttributeValue::S(replica_id.to_string()))
            .send()
            .await
            .context("control-plane delete_ws_mesh_peer failed")?;
        Ok(())
    }

    /// Lists all active `solid-daemon` replicas whose heartbeat is within `max_age_ms`.
    pub async fn list_ws_mesh_peers(
        &self,
        max_age_ms: u64,
        now_ms: u64,
    ) -> Result<Vec<(String, String)>> {
        let out = self
            .client
            .query()
            .table_name(&self.table_name)
            .consistent_read(false)
            .key_condition_expression("pk = :pk")
            .expression_attribute_values(":pk", AttributeValue::S("WS_MESH#PEERS".to_string()))
            .send()
            .await
            .context("control-plane list_ws_mesh_peers failed")?;
        let mut peers = Vec::new();
        for row in out.items() {
            let Some(Ok(replica_id)) = row.get("sk").map(|v| v.as_s()) else {
                continue;
            };
            let Some(Ok(url)) = row.get("peer_url").map(|v| v.as_s()) else {
                continue;
            };
            let updated_ms: u64 = row
                .get("updated_at_ms")
                .and_then(|v| v.as_n().ok())
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            if now_ms.saturating_sub(updated_ms) <= max_age_ms {
                peers.push((replica_id.clone(), url.clone()));
            }
        }
        Ok(peers)
    }

    /// Atomically claims a periodic health check lease `(lease_key, time_bucket)` across the
    /// entire cluster so **at most one** replica executes a health check for an app within its
    /// cadence window — even during rolling deploys, autoscaling, or brief clock skew.
    ///
    /// Does NOT bump `CONTROL#VERSION` (zero extra control-plane sync traffic). Items expire
    /// automatically via DynamoDB `ttl_epoch_s`.
    pub async fn claim_health_check_bucket(
        &self,
        lease_key: &str,
        time_bucket: u64,
        now_s: u64,
        interval_secs: u64,
        owner_replica_id: &str,
    ) -> Result<bool> {
        let pk = format!("HEALTH_LEASE#{lease_key}");
        let min_gap = interval_secs.saturating_sub(3).max(1);
        let min_prev_ts = now_s.saturating_sub(min_gap);
        let ttl_epoch_s = now_s.saturating_add(interval_secs.max(3_600).saturating_mul(2));
        let res = self
            .client
            .put_item()
            .table_name(&self.table_name)
            .item("pk", AttributeValue::S(pk))
            .item("sk", AttributeValue::S("BUCKET".to_string()))
            .item("bucket", AttributeValue::N(time_bucket.to_string()))
            .item("checked_at_epoch_s", AttributeValue::N(now_s.to_string()))
            .item("owner", AttributeValue::S(owner_replica_id.to_string()))
            .item("ttl_epoch_s", AttributeValue::N(ttl_epoch_s.to_string()))
            .condition_expression(
                "attribute_not_exists(pk) OR (#b < :new_bucket AND (attribute_not_exists(checked_at_epoch_s) OR checked_at_epoch_s <= :min_prev_ts))",
            )
            .expression_attribute_names("#b", "bucket")
            .expression_attribute_values(":new_bucket", AttributeValue::N(time_bucket.to_string()))
            .expression_attribute_values(":min_prev_ts", AttributeValue::N(min_prev_ts.to_string()))
            .send()
            .await;
        match res {
            Ok(_) => Ok(true),
            Err(sdk_err) => {
                if matches!(
                    sdk_err.as_service_error(),
                    Some(PutItemError::ConditionalCheckFailedException(_))
                ) {
                    Ok(false)
                } else {
                    Err(sdk_err).context("control-plane claim_health_check_bucket failed")
                }
            }
        }
    }
}

#[async_trait]
impl OverageDebitor for ControlPlaneStore {
    async fn debit_org_overage(
        &self,
        account_id: &str,
        debit_microcents: u64,
    ) -> std::result::Result<u64, BillingError> {
        match self
            .debit_account_overage_atomic(account_id, debit_microcents)
            .await
        {
            Ok(Some(new_balance)) => Ok(new_balance),
            Ok(None) => Err(BillingError::PaymentRequired(format!(
                "organisation '{account_id}' not found"
            ))),
            Err(e) => Err(BillingError::PaymentRequired(e.to_string())),
        }
    }
}

#[cfg(test)]
mod coalesced_debit_tests {
    use super::*;

    #[tokio::test]
    async fn coalesced_batch_collapses_burst_into_single_atomic_debit() {
        let balance = Arc::new(AtomicU64::new(10_000));
        let cas_calls = Arc::new(AtomicU64::new(0));
        let mut pairs = Vec::new();
        let mut receivers = Vec::new();
        for _ in 0..50 {
            let (tx, rx) = tokio::sync::oneshot::channel();
            pairs.push((7u64, tx));
            receivers.push(rx);
        }
        let b = balance.clone();
        let c = cas_calls.clone();
        execute_coalesced_account_batch(pairs, move |amt| {
            let b = b.clone();
            let c = c.clone();
            async move {
                c.fetch_add(1, Ordering::SeqCst);
                let prev = b.fetch_sub(amt, Ordering::SeqCst);
                assert!(prev >= amt);
                Ok(prev - amt)
            }
        })
        .await;

        assert_eq!(cas_calls.load(Ordering::SeqCst), 1);
        assert_eq!(balance.load(Ordering::SeqCst), 10_000 - 50 * 7);
        for rx in receivers {
            assert_eq!(rx.await.unwrap().unwrap(), 10_000 - 350);
        }
    }

    #[tokio::test]
    async fn coalesced_batch_falls_back_cleanly_on_partial_insufficient_credits() {
        let balance = Arc::new(Mutex::new(25u64));
        let mut pairs = Vec::new();
        let mut receivers = Vec::new();
        for _ in 0..5 {
            let (tx, rx) = tokio::sync::oneshot::channel();
            pairs.push((10u64, tx));
            receivers.push(rx);
        }
        let b = balance.clone();
        execute_coalesced_account_batch(pairs, move |amt| {
            let b = b.clone();
            async move {
                let mut g = b.lock().unwrap();
                if *g < amt {
                    anyhow::bail!("insufficient organisation prepaid overage credits");
                }
                *g -= amt;
                Ok(*g)
            }
        })
        .await;

        let mut ok_count = 0usize;
        let mut insuf_count = 0usize;
        for rx in receivers {
            match rx.await.unwrap() {
                Ok(_) => ok_count += 1,
                Err(e) if e.contains("insufficient") => insuf_count += 1,
                Err(e) => panic!("unexpected error: {e}"),
            }
        }
        assert_eq!(ok_count, 2);
        assert_eq!(insuf_count, 3);
        assert_eq!(*balance.lock().unwrap(), 5);
    }
}
