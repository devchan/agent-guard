use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use redis::aio::ConnectionManager;
use redis::Script;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::canonical::{canonical_json, sha256_hex};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Error)]
pub enum StateError {
    #[error("distributed state store unavailable (fail-closed): {0}")]
    StoreUnavailable(String),
    #[error("session '{session_id}' bound to another tenant or subject")]
    SessionBindingMismatch { session_id: String },
    #[error("rate limit exceeded for session '{session_id}' ({count}/{limit} per min)")]
    RateLimitExceeded {
        session_id: String,
        count: u64,
        limit: u64,
    },
    #[error("loop detector tripped on '{tool}' ({consecutive}/{threshold} identical calls)")]
    LoopDetected {
        tool: String,
        consecutive: u64,
        threshold: u64,
    },
    #[error("session token budget exceeded ({used} + {requested} > {budget})")]
    BudgetExceeded {
        used: u64,
        requested: u64,
        budget: u64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionBinding {
    pub tenant_id: String,
    pub sub: String,
    pub upstream_group: String,
}

#[derive(Debug, Clone, Copy)]
pub struct CircuitLimits {
    pub rate_limit_per_min: u64,
    pub subject_rate_limit_per_min: u64,
    pub loop_threshold: u64,
    pub token_budget: u64,
    pub subject_token_budget: u64,
    pub estimated_tokens: u64,
}

pub trait StateStore: Send + Sync {
    fn get_str<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<String>, StateError>>;
    fn set_ex<'a>(
        &'a self,
        key: &'a str,
        val: &'a str,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<(), StateError>>;
    fn set_nx_ex<'a>(
        &'a self,
        key: &'a str,
        val: &'a str,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<bool, StateError>>;
    fn compare_and_set_ex<'a>(
        &'a self,
        key: &'a str,
        expected_val: &'a str,
        new_val: &'a str,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<bool, StateError>>;
    fn check_rate_limit<'a>(
        &'a self,
        key: &'a str,
        now_ms: i64,
        window_ms: i64,
        limit: u64,
        member: &'a str,
    ) -> BoxFuture<'a, Result<(bool, u64), StateError>>;
    fn check_loop<'a>(
        &'a self,
        key: &'a str,
        call_hash: &'a str,
        threshold: u64,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<(bool, u64), StateError>>;
    fn check_budget<'a>(
        &'a self,
        key: &'a str,
        cost: u64,
        budget: u64,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<(bool, u64), StateError>>;
    fn check_all_atomic<'a>(
        &'a self,
        keys: [&'a str; 5],
        now_ms: i64,
        window_ms: i64,
        limits: CircuitLimits,
        member: &'a str,
        call_hash: &'a str,
    ) -> BoxFuture<'a, Result<(bool, u8, u64), StateError>>;
}

#[derive(Clone)]
pub struct RedisStateStore {
    conn: ConnectionManager,
}

impl RedisStateStore {
    pub async fn connect(redis_url: &str) -> Result<Self, StateError> {
        let client = redis::Client::open(redis_url)
            .map_err(|e| StateError::StoreUnavailable(e.to_string()))?;
        let conn = ConnectionManager::new(client)
            .await
            .map_err(|e| StateError::StoreUnavailable(e.to_string()))?;
        Ok(Self { conn })
    }
}

const CHECK_ALL_LUA: &str = r#"
local rl_key = KEYS[1]
local sub_rl_key = KEYS[2]
local loop_key = KEYS[3]
local budget_key = KEYS[4]
local sub_budget_key = KEYS[5]

local now_ms = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[2])
local rl_limit = tonumber(ARGV[3])
local sub_rl_limit = tonumber(ARGV[4])
local member = ARGV[5]
local call_hash = ARGV[6]
local loop_threshold = tonumber(ARGV[7])
local cost = tonumber(ARGV[8])
local budget = tonumber(ARGV[9])
local sub_budget = tonumber(ARGV[10])

local rl_ttl = math.ceil(window_ms / 1000) + 5
redis.call('ZREMRANGEBYSCORE', rl_key, '-inf', now_ms - window_ms)
local rl_count = redis.call('ZCARD', rl_key)
if rl_count >= rl_limit then
  return {0, 1, rl_count}
end

redis.call('ZREMRANGEBYSCORE', sub_rl_key, '-inf', now_ms - window_ms)
local sub_rl_count = redis.call('ZCARD', sub_rl_key)
if sub_rl_count >= sub_rl_limit then
  return {0, 2, sub_rl_count}
end

local prev_hash = redis.call('HGET', loop_key, 'hash')
local loop_count = 1
if prev_hash == call_hash then
  loop_count = tonumber(redis.call('HGET', loop_key, 'count') or '0') + 1
end
redis.call('HSET', loop_key, 'hash', call_hash, 'count', loop_count)
redis.call('EXPIRE', loop_key, 300)
if loop_count >= loop_threshold then
  return {0, 3, loop_count}
end

local cur_budget = tonumber(redis.call('GET', budget_key) or '0')
if (cur_budget + cost) > budget then
  return {0, 4, cur_budget}
end

local cur_sub_budget = tonumber(redis.call('GET', sub_budget_key) or '0')
if (cur_sub_budget + cost) > sub_budget then
  return {0, 5, cur_sub_budget}
end

redis.call('ZADD', rl_key, now_ms, member)
redis.call('EXPIRE', rl_key, rl_ttl)
redis.call('ZADD', sub_rl_key, now_ms, member)
redis.call('EXPIRE', sub_rl_key, rl_ttl)
redis.call('INCRBY', budget_key, cost)
redis.call('EXPIRE', budget_key, 3600)
redis.call('INCRBY', sub_budget_key, cost)
redis.call('EXPIRE', sub_budget_key, 3600)
return {1, 0, 0}
"#;

const CAS_LUA: &str = r#"
local key = KEYS[1]
local expected = ARGV[1]
local new_val = ARGV[2]
local ttl_sec = tonumber(ARGV[3])
local cur = redis.call('GET', key)
if cur ~= expected then
  return 0
end
redis.call('SET', key, new_val, 'EX', ttl_sec)
return 1
"#;

const RATE_LIMIT_LUA: &str = r#"
local key = KEYS[1]
local now_ms = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]
local ttl_sec = math.ceil(window_ms / 1000) + 5
redis.call('ZREMRANGEBYSCORE', key, '-inf', now_ms - window_ms)
local count = redis.call('ZCARD', key)
if count >= limit then
  return {0, count}
end
redis.call('ZADD', key, now_ms, member)
redis.call('EXPIRE', key, ttl_sec)
return {1, count + 1}
"#;

const LOOP_LUA: &str = r#"
local key = KEYS[1]
local call_hash = ARGV[1]
local threshold = tonumber(ARGV[2])
local ttl_sec = tonumber(ARGV[3])
local prev_hash = redis.call('HGET', key, 'hash')
local count = 1
if prev_hash == call_hash then
  count = tonumber(redis.call('HGET', key, 'count') or '0') + 1
end
redis.call('HSET', key, 'hash', call_hash, 'count', count)
redis.call('EXPIRE', key, ttl_sec)
if count >= threshold then
  return {0, count}
end
return {1, count}
"#;

const BUDGET_LUA: &str = r#"
local key = KEYS[1]
local cost = tonumber(ARGV[1])
local budget = tonumber(ARGV[2])
local ttl_sec = tonumber(ARGV[3])
local current = tonumber(redis.call('GET', key) or '0')
if (current + cost) > budget then
  return {0, current}
end
local updated = redis.call('INCRBY', key, cost)
redis.call('EXPIRE', key, ttl_sec)
return {1, updated}
"#;

impl StateStore for RedisStateStore {
    fn get_str<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<String>, StateError>> {
        Box::pin(async move {
            let mut c = self.conn.clone();
            redis::cmd("GET")
                .arg(key)
                .query_async(&mut c)
                .await
                .map_err(|e| StateError::StoreUnavailable(e.to_string()))
        })
    }

    fn set_ex<'a>(
        &'a self,
        key: &'a str,
        val: &'a str,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<(), StateError>> {
        Box::pin(async move {
            let mut c = self.conn.clone();
            redis::cmd("SET")
                .arg(key)
                .arg(val)
                .arg("EX")
                .arg(ttl_secs)
                .query_async::<()>(&mut c)
                .await
                .map_err(|e| StateError::StoreUnavailable(e.to_string()))
        })
    }

    fn set_nx_ex<'a>(
        &'a self,
        key: &'a str,
        val: &'a str,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<bool, StateError>> {
        Box::pin(async move {
            let mut c = self.conn.clone();
            let res: Option<String> = redis::cmd("SET")
                .arg(key)
                .arg(val)
                .arg("NX")
                .arg("EX")
                .arg(ttl_secs)
                .query_async(&mut c)
                .await
                .map_err(|e| StateError::StoreUnavailable(e.to_string()))?;
            Ok(res.is_some())
        })
    }

    fn compare_and_set_ex<'a>(
        &'a self,
        key: &'a str,
        expected_val: &'a str,
        new_val: &'a str,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<bool, StateError>> {
        Box::pin(async move {
            let mut c = self.conn.clone();
            let script = Script::new(CAS_LUA);
            let res: i64 = script
                .key(key)
                .arg(expected_val)
                .arg(new_val)
                .arg(ttl_secs as i64)
                .invoke_async(&mut c)
                .await
                .map_err(|e| StateError::StoreUnavailable(e.to_string()))?;
            Ok(res == 1)
        })
    }

    fn check_rate_limit<'a>(
        &'a self,
        key: &'a str,
        now_ms: i64,
        window_ms: i64,
        limit: u64,
        member: &'a str,
    ) -> BoxFuture<'a, Result<(bool, u64), StateError>> {
        Box::pin(async move {
            let mut c = self.conn.clone();
            let script = Script::new(RATE_LIMIT_LUA);
            let res: Vec<i64> = script
                .key(key)
                .arg(now_ms)
                .arg(window_ms)
                .arg(limit as i64)
                .arg(member)
                .invoke_async(&mut c)
                .await
                .map_err(|e| StateError::StoreUnavailable(e.to_string()))?;
            Ok((
                res.first().copied().unwrap_or(0) == 1,
                res.get(1).copied().unwrap_or(0) as u64,
            ))
        })
    }

    fn check_loop<'a>(
        &'a self,
        key: &'a str,
        call_hash: &'a str,
        threshold: u64,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<(bool, u64), StateError>> {
        Box::pin(async move {
            let mut c = self.conn.clone();
            let script = Script::new(LOOP_LUA);
            let res: Vec<i64> = script
                .key(key)
                .arg(call_hash)
                .arg(threshold as i64)
                .arg(ttl_secs as i64)
                .invoke_async(&mut c)
                .await
                .map_err(|e| StateError::StoreUnavailable(e.to_string()))?;
            Ok((
                res.first().copied().unwrap_or(0) == 1,
                res.get(1).copied().unwrap_or(0) as u64,
            ))
        })
    }

    fn check_budget<'a>(
        &'a self,
        key: &'a str,
        cost: u64,
        budget: u64,
        ttl_secs: u64,
    ) -> BoxFuture<'a, Result<(bool, u64), StateError>> {
        Box::pin(async move {
            let mut c = self.conn.clone();
            let script = Script::new(BUDGET_LUA);
            let res: Vec<i64> = script
                .key(key)
                .arg(cost as i64)
                .arg(budget as i64)
                .arg(ttl_secs as i64)
                .invoke_async(&mut c)
                .await
                .map_err(|e| StateError::StoreUnavailable(e.to_string()))?;
            Ok((
                res.first().copied().unwrap_or(0) == 1,
                res.get(1).copied().unwrap_or(0) as u64,
            ))
        })
    }

    fn check_all_atomic<'a>(
        &'a self,
        keys: [&'a str; 5],
        now_ms: i64,
        window_ms: i64,
        limits: CircuitLimits,
        member: &'a str,
        call_hash: &'a str,
    ) -> BoxFuture<'a, Result<(bool, u8, u64), StateError>> {
        Box::pin(async move {
            let mut c = self.conn.clone();
            let script = Script::new(CHECK_ALL_LUA);
            let res: Vec<i64> = script
                .key(keys[0])
                .key(keys[1])
                .key(keys[2])
                .key(keys[3])
                .key(keys[4])
                .arg(now_ms)
                .arg(window_ms)
                .arg(limits.rate_limit_per_min as i64)
                .arg(limits.subject_rate_limit_per_min as i64)
                .arg(member)
                .arg(call_hash)
                .arg(limits.loop_threshold as i64)
                .arg(limits.estimated_tokens as i64)
                .arg(limits.token_budget as i64)
                .arg(limits.subject_token_budget as i64)
                .invoke_async(&mut c)
                .await
                .map_err(|e| StateError::StoreUnavailable(e.to_string()))?;
            Ok((
                res.first().copied().unwrap_or(0) == 1,
                res.get(1).copied().unwrap_or(0) as u8,
                res.get(2).copied().unwrap_or(0) as u64,
            ))
        })
    }
}

#[derive(Clone)]
pub struct CircuitBreaker {
    store: Arc<dyn StateStore>,
}

impl CircuitBreaker {
    pub fn new(store: Arc<dyn StateStore>) -> Self {
        Self { store }
    }

    pub fn store(&self) -> &Arc<dyn StateStore> {
        &self.store
    }

    pub async fn verify_or_bind_session(
        &self,
        session_id: &str,
        tenant_id: &str,
        sub: &str,
        upstream_group: &str,
    ) -> Result<(), StateError> {
        let key = format!("ag:session:{session_id}");
        let binding = SessionBinding {
            tenant_id: tenant_id.to_string(),
            sub: sub.to_string(),
            upstream_group: upstream_group.to_string(),
        };
        let encoded = serde_json::to_string(&binding)
            .map_err(|e| StateError::StoreUnavailable(e.to_string()))?;

        let inserted = self.store.set_nx_ex(&key, &encoded, 3600).await?;
        if inserted {
            return Ok(());
        }

        let existing_raw = self
            .store
            .get_str(&key)
            .await?
            .ok_or_else(|| StateError::StoreUnavailable("session disappeared".to_string()))?;
        let existing: SessionBinding = serde_json::from_str(&existing_raw)
            .map_err(|e| StateError::StoreUnavailable(e.to_string()))?;

        if existing.tenant_id != tenant_id
            || existing.sub != sub
            || existing.upstream_group != upstream_group
        {
            return Err(StateError::SessionBindingMismatch {
                session_id: session_id.to_string(),
            });
        }
        Ok(())
    }

    pub async fn check_all(
        &self,
        tenant_id: &str,
        sub: &str,
        session_id: &str,
        tool_name: &str,
        args: &serde_json::Value,
        limits: CircuitLimits,
    ) -> Result<(), StateError> {
        let now_ms = chrono::Utc::now().timestamp_millis();
        let member = format!("{now_ms}:{}", uuid::Uuid::new_v4());
        let rl_key = format!("ag:{tenant_id}:rl:{session_id}");
        let sub_rl_key = format!("ag:{tenant_id}:sub_rl:{sub}");
        let call_sig = format!("{tool_name}:{}", canonical_json(args));
        let call_hash = sha256_hex(call_sig.as_bytes());
        let loop_key = format!("ag:{tenant_id}:loop:{session_id}");
        let budget_key = format!("ag:{tenant_id}:budget:{session_id}");
        let sub_budget_key = format!("ag:{tenant_id}:sub_budget:{sub}");

        let (ok, code, val) = self
            .store
            .check_all_atomic(
                [
                    &rl_key,
                    &sub_rl_key,
                    &loop_key,
                    &budget_key,
                    &sub_budget_key,
                ],
                now_ms,
                60_000,
                limits,
                &member,
                &call_hash,
            )
            .await?;

        if ok {
            return Ok(());
        }

        match code {
            1 => Err(StateError::RateLimitExceeded {
                session_id: session_id.to_string(),
                count: val,
                limit: limits.rate_limit_per_min,
            }),
            2 => Err(StateError::RateLimitExceeded {
                session_id: format!("subject:{sub}"),
                count: val,
                limit: limits.subject_rate_limit_per_min,
            }),
            3 => Err(StateError::LoopDetected {
                tool: tool_name.to_string(),
                consecutive: val,
                threshold: limits.loop_threshold,
            }),
            4 => Err(StateError::BudgetExceeded {
                used: val,
                requested: limits.estimated_tokens,
                budget: limits.token_budget,
            }),
            _ => Err(StateError::BudgetExceeded {
                used: val,
                requested: limits.estimated_tokens,
                budget: limits.subject_token_budget,
            }),
        }
    }
}
