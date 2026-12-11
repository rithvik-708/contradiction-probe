//! SQLite persistence. One connection behind a mutex; inserts run on the blocking pool.

use anyhow::{Context, Result};
use rusqlite::{params, Connection};
use std::path::Path;
use std::sync::{Arc, Mutex};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  created_at INTEGER NOT NULL,
  client_ip TEXT NOT NULL,
  client_port INTEGER NOT NULL,
  verdict TEXT NOT NULL,
  wire_json TEXT,
  browser_json TEXT NOT NULL,
  http_json TEXT NOT NULL,
  checks_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_created ON sessions(created_at);
";

#[derive(Debug, Clone)]
pub struct SessionRow {
    pub id: String,
    pub created_at: i64,
    pub client_ip: String,
    pub client_port: u16,
    pub verdict: String,
    pub wire_json: Option<String>,
    pub browser_json: String,
    pub http_json: String,
    pub checks_json: String,
}

#[derive(Clone)]
pub struct Db {
    conn: Arc<Mutex<Connection>>,
}

impl Db {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self> {
        // journal_mode returns a row, so use query_row rather than execute.
        let _mode: String = conn.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))?;
        conn.execute_batch(SCHEMA).context("creating schema")?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    fn insert_blocking(&self, row: &SessionRow) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("db mutex poisoned"))?;
        conn.execute(
            "INSERT INTO sessions (id, created_at, client_ip, client_port, verdict, wire_json, browser_json, http_json, checks_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                row.id,
                row.created_at,
                row.client_ip,
                row.client_port,
                row.verdict,
                row.wire_json,
                row.browser_json,
                row.http_json,
                row.checks_json
            ],
        )?;
        Ok(())
    }

    pub async fn insert(&self, row: SessionRow) -> Result<()> {
        let db = self.clone();
        tokio::task::spawn_blocking(move || db.insert_blocking(&row)).await?
    }

    pub fn count(&self) -> Result<i64> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("db mutex poisoned"))?;
        Ok(conn.query_row("SELECT COUNT(*) FROM sessions", [], |r| r.get(0))?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn insert_and_count() {
        let db = Db::open_in_memory().expect("open");
        db.insert(SessionRow {
            id: "a".into(),
            created_at: 1,
            client_ip: "127.0.0.1".into(),
            client_port: 1234,
            verdict: "PASS".into(),
            wire_json: None,
            browser_json: "{}".into(),
            http_json: "{}".into(),
            checks_json: "[]".into(),
        })
        .await
        .expect("insert");
        assert_eq!(db.count().expect("count"), 1);
    }
}
