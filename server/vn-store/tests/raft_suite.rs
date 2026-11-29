// SPDX-License-Identifier: MIT OR Apache-2.0
//! openraft 0.10.1 storage conformance suite (`openraft::testing::log::Suite`) against the production adapters
//! (`LogStore` + `SmStore`) on both engines: redb in a temp directory and the in-memory engine
//! (openraft getting-started §3 "Ensure the storage implementation is correct").

use std::fmt;
use std::sync::Arc;

use openraft::StorageError as RaftStorageError;
use openraft::testing::log::{StoreBuilder, Suite};
use openraft::type_config::TypeConfigExt;
use openraft::type_config::alias::LogIdOf;
use serde::{Deserialize, Serialize};
use vn_store::storage::{
    DurablePolicy, Engine, EngineOptions, LogStore, MemEngine, RedbEngine, SmStore,
    StateMachineCore, StorageError, TagKey,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Add(pub u64);
impl fmt::Display for Add {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Add({})", self.0)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sum(pub u64);

openraft::declare_raft_types!(
    pub TestConfig: D = Add, R = Sum
);

#[derive(Debug, Default)]
struct Adder {
    total: u64,
}

impl StateMachineCore<TestConfig> for Adder {
    fn apply(&mut self, _log_id: &LogIdOf<TestConfig>, command: &Add) -> Sum {
        self.total = self.total.wrapping_add(command.0);
        Sum(self.total)
    }
    fn empty_response(&self) -> Sum {
        Sum(self.total)
    }
    fn encode_state(&self) -> Result<Vec<u8>, StorageError> {
        Ok(self.total.to_le_bytes().to_vec())
    }
    fn restore_state(&mut self, bytes: &[u8]) -> Result<(), StorageError> {
        let arr: [u8; 8] = bytes
            .try_into()
            .map_err(|_| StorageError::Decode("adder state".into()))?;
        self.total = u64::from_le_bytes(arr);
        Ok(())
    }
}

type Log = LogStore<TestConfig>;
type Sm = SmStore<TestConfig, Adder>;

fn storage_error(e: StorageError) -> RaftStorageError<TestConfig> {
    let io: std::io::Error = e.into();
    RaftStorageError::read(TestConfig::err_from_error(&io))
}

struct MemBuilder;

impl StoreBuilder<TestConfig, Log, Sm, ()> for MemBuilder {
    async fn build(&self) -> Result<((), Log, Sm), RaftStorageError<TestConfig>> {
        let engine: Arc<dyn Engine> = Arc::new(MemEngine::new());
        let log = LogStore::new(Arc::clone(&engine), 3, TagKey::insecure_test_key());
        let sm = SmStore::open(
            engine,
            3,
            TagKey::insecure_test_key(),
            Adder::default(),
            DurablePolicy::default(),
        )
        .map_err(storage_error)?;
        Ok(((), log, sm))
    }
}

struct RedbBuilder;

impl StoreBuilder<TestConfig, Log, Sm, tempfile::TempDir> for RedbBuilder {
    async fn build(&self) -> Result<(tempfile::TempDir, Log, Sm), RaftStorageError<TestConfig>> {
        let dir = tempfile::tempdir().map_err(|e| storage_error(StorageError::Io(e)))?;
        let log_engine: Arc<dyn Engine> = Arc::new(
            RedbEngine::open(&dir.path().join("log.redb"), EngineOptions::default())
                .map_err(storage_error)?,
        );
        let sm_engine: Arc<dyn Engine> = Arc::new(
            RedbEngine::open(&dir.path().join("sm.redb"), EngineOptions::default())
                .map_err(storage_error)?,
        );
        let log = LogStore::new(log_engine, 9, TagKey::insecure_test_key());
        let sm = SmStore::open(
            sm_engine,
            9,
            TagKey::insecure_test_key(),
            Adder::default(),
            DurablePolicy::default(),
        )
        .map_err(storage_error)?;
        Ok((dir, log, sm))
    }
}

/// The same suite with the log on the group-commit writer (ADR-0008 §D2), as `vn-store` and the cell manager run it.
struct GroupCommitBuilder;

impl StoreBuilder<TestConfig, Log, Sm, ()> for GroupCommitBuilder {
    async fn build(&self) -> Result<((), Log, Sm), RaftStorageError<TestConfig>> {
        let engine: Arc<dyn Engine> = Arc::new(MemEngine::new());
        let writer = vn_store::storage::LogWriter::spawn(
            Arc::clone(&engine),
            vn_store::storage::GroupCommitConfig::default(),
        );
        let log = LogStore::with_writer(writer, 5, TagKey::insecure_test_key());
        let sm = SmStore::open(
            engine,
            5,
            TagKey::insecure_test_key(),
            Adder::default(),
            DurablePolicy::default(),
        )
        .map_err(storage_error)?;
        Ok(((), log, sm))
    }
}

#[test]
fn openraft_suite_group_commit_writer() {
    TestConfig::run(async {
        Suite::test_all(GroupCommitBuilder).await.unwrap();
    });
}

#[test]
fn openraft_suite_mem_engine() {
    TestConfig::run(async {
        Suite::test_all(MemBuilder).await.unwrap();
    });
}

#[test]
fn openraft_suite_redb_engine() {
    TestConfig::run(async {
        Suite::test_all(RedbBuilder).await.unwrap();
    });
}
