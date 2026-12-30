// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Praxis Contributors

use std::fmt;
use std::time::Duration;

use async_trait::async_trait;
use deadpool_redis::{Pool, PoolError};
use metering_admission::{AdmissionError, KVStore};

use super::config::Connection;
use crate::session::valkey::connection::build_pool;

// -----------------------------------------------------------------------------
// Store
// -----------------------------------------------------------------------------

/// The Metering Service's flag store, read over the shared Valkey pool.
///
/// Keys reach the store verbatim, in one `MGET`: the layer's key prefixing
/// and hashing are never applied, or every read would miss and read as
/// allow. The pool connects lazily, so an unreachable store fails the first
/// read rather than the load. Acquisition and the command are bounded by the
/// connection's timeouts, so a read takes at most their sum.
pub struct ValkeyFlagStore {
    command_timeout: Duration,
    connect_timeout: Duration,
    pool: Pool,
}

impl ValkeyFlagStore {
    /// Builds the pool without connecting.
    ///
    /// # Errors
    ///
    /// A message when the pool cannot be built from the connection settings.
    pub fn new(connection: &Connection) -> Result<Self, String> {
        let settings = connection.settings();
        Ok(Self {
            command_timeout: Duration::from_millis(settings.command_timeout_ms),
            connect_timeout: Duration::from_millis(settings.connect_timeout_ms),
            pool: build_pool(settings).map_err(|error| format!("connection: {error}"))?,
        })
    }
}

impl fmt::Debug for ValkeyFlagStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValkeyFlagStore")
            .field("command_timeout", &self.command_timeout)
            .field("connect_timeout", &self.connect_timeout)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl KVStore for ValkeyFlagStore {
    async fn get(&self, keys: &[String]) -> Result<Vec<Option<String>>, AdmissionError> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }

        let mut conn = match tokio::time::timeout(self.connect_timeout, self.pool.get()).await {
            Ok(Ok(conn)) => conn,
            Ok(Err(error)) => return Err(classify_pool(error)),
            Err(_elapsed) => return Err(AdmissionError::Timeout),
        };

        let mut mget = redis::cmd("MGET");
        mget.arg(keys);
        let read = mget.query_async::<Vec<Option<String>>>(&mut conn);
        match tokio::time::timeout(self.command_timeout, read).await {
            Ok(values) => values.map_err(AdmissionError::from),
            Err(_elapsed) => Err(AdmissionError::Timeout),
        }
    }
}

// -----------------------------------------------------------------------------
// Utilities
// -----------------------------------------------------------------------------

/// Pool failures, classified as the crate classifies store errors: a
/// timeout or an unreachable server is transient, anything else (such as an
/// authentication failure surfaced while connecting) is permanent.
fn classify_pool(error: PoolError) -> AdmissionError {
    match error {
        PoolError::Backend(error) => AdmissionError::from(error),
        PoolError::Timeout(_) => AdmissionError::Timeout,
        PoolError::Closed | PoolError::NoRuntimeSpecified | PoolError::PostCreateHook(_) => {
            AdmissionError::Unavailable(error.to_string())
        },
    }
}

// -----------------------------------------------------------------------------
// Tests
// -----------------------------------------------------------------------------

#[cfg(test)]
#[expect(clippy::expect_used, reason = "tests assert store outcomes")]
mod tests {
    use std::time::{Duration, Instant};

    use metering_admission::{AdmissionError, KVStore as _};
    use serde_json::json;

    use super::ValkeyFlagStore;
    use crate::plugins::budget::config::Connection;

    #[test]
    fn building_the_store_does_not_connect() {
        let store = ValkeyFlagStore::new(&connection(json!({ "endpoint": "localhost:1" })));

        assert!(
            store.is_ok(),
            "the pool is lazy, so a closed port does not fail the load"
        );
    }

    #[tokio::test]
    async fn no_keys_reads_nothing() -> Result<(), AdmissionError> {
        let store = ValkeyFlagStore::new(&connection(json!({ "endpoint": "localhost:1" })))
            .expect("the store builds");

        assert_eq!(
            store.get(&[]).await?,
            Vec::<Option<String>>::new(),
            "no I/O for no keys"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_refused_connection_is_unavailable() {
        let store = ValkeyFlagStore::new(&connection(json!({ "endpoint": "localhost:1" })))
            .expect("the store builds");

        let result = store.get(&["k".to_owned()]).await;

        assert!(
            matches!(
                result,
                Err(AdmissionError::Unavailable(_) | AdmissionError::Timeout)
            ),
            "a closed port is transient: {result:?}"
        );
    }

    #[tokio::test]
    async fn a_stalled_server_times_out_within_the_connect_timeout() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let store = ValkeyFlagStore::new(&connection(json!({
            "endpoint": format!("127.0.0.1:{port}"),
            "connect_timeout_ms": 100,
            "command_timeout_ms": 100
        })))
        .expect("the store builds");

        let started = Instant::now();
        let result = store.get(&["k".to_owned()]).await;

        assert!(
            matches!(result, Err(AdmissionError::Timeout)),
            "a server that never answers times out: {result:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "the read is bounded by the timeouts, took {:?}",
            started.elapsed()
        );
        drop(listener);
    }

    // -------------------------------------------------------------------------
    // Test Utilities
    // -------------------------------------------------------------------------

    fn connection(block: serde_json::Value) -> Connection {
        serde_json::from_value(block).expect("the connection parses")
    }
}
