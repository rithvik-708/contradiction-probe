//! Concurrent fingerprint store keyed by the client's (ip, port), with time-based eviction.

use crate::types::TcpFingerprint;
use dashmap::DashMap;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Keep-alive / HTTP/2 connections can carry the POST minutes after the SYN.
pub const RETENTION: Duration = Duration::from_secs(10 * 60);
pub const PURGE_EVERY: Duration = Duration::from_secs(30);
/// Hard cap so a SYN flood can't exhaust memory.
pub const MAX_ENTRIES: usize = 200_000;
pub const LOOKUP_RETRIES: u32 = 5;
pub const LOOKUP_RETRY_DELAY: Duration = Duration::from_millis(40);

pub type Key = (Ipv4Addr, u16);

#[derive(Clone, Default)]
pub struct Store {
    map: Arc<DashMap<Key, (TcpFingerprint, Instant)>>,
}

impl Store {
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert (or overwrite) the fingerprint for `(src, src_port)`.
    /// Returns false if the store is full and the entry was dropped.
    pub fn insert(&self, fp: TcpFingerprint, now: Instant) -> bool {
        let key = (fp.src, fp.src_port);
        if self.map.len() >= MAX_ENTRIES && !self.map.contains_key(&key) {
            return false;
        }
        self.map.insert(key, (fp, now));
        true
    }

    pub fn get(&self, key: &Key) -> Option<TcpFingerprint> {
        self.map.get(key).and_then(|e| {
            let (fp, at) = e.value();
            (at.elapsed() < RETENTION).then(|| fp.clone())
        })
    }

    /// Lookup with a short retry to cover the race where the handler runs before the
    /// sniffer thread has processed the SYN.
    pub async fn lookup(&self, key: &Key) -> Option<TcpFingerprint> {
        for attempt in 0..=LOOKUP_RETRIES {
            if let Some(fp) = self.get(key) {
                return Some(fp);
            }
            if attempt < LOOKUP_RETRIES {
                tokio::time::sleep(LOOKUP_RETRY_DELAY).await;
            }
        }
        None
    }

    /// Remove entries older than `RETENTION` as of `now`. Returns how many were removed.
    pub fn purge(&self, now: Instant) -> usize {
        let before = self.map.len();
        self.map
            .retain(|_, (_, at)| now.saturating_duration_since(*at) < RETENTION);
        before.saturating_sub(self.map.len())
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Spawn the periodic purge task on the current tokio runtime.
    pub fn spawn_purge_task(&self) -> tokio::task::JoinHandle<()> {
        let store = self.clone();
        tokio::spawn(async move {
            let mut iv = tokio::time::interval(PURGE_EVERY);
            loop {
                iv.tick().await;
                let n = store.purge(Instant::now());
                if n > 0 {
                    tracing::debug!(removed = n, remaining = store.len(), "purged fingerprints");
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::infer_initial_ttl;

    fn fp(port: u16) -> TcpFingerprint {
        TcpFingerprint {
            src: Ipv4Addr::new(10, 0, 0, 1),
            src_port: port,
            dst_port: 443,
            ttl: 60,
            inferred_initial_ttl: infer_initial_ttl(60),
            hops: 4,
            window: 64240,
            mss: Some(1460),
            wscale: Some(7),
            sack_perm: true,
            timestamps: true,
            options_order: "M,S,T,N,W".into(),
            ip_id: 0,
            df: true,
            captured_at_unix_ms: 0,
        }
    }

    #[test]
    fn insert_overwrite_purge() {
        let s = Store::new();
        let t0 = Instant::now();
        assert!(s.insert(fp(1), t0));
        let mut f2 = fp(1);
        f2.ttl = 50;
        assert!(s.insert(f2, t0));
        assert_eq!(s.len(), 1);
        assert_eq!(
            s.get(&(Ipv4Addr::new(10, 0, 0, 1), 1)).map(|f| f.ttl),
            Some(50)
        );
        assert_eq!(s.purge(t0 + Duration::from_secs(60)), 0);
        assert_eq!(s.purge(t0 + RETENTION + Duration::from_secs(1)), 1);
        assert!(s.is_empty());
    }

    #[tokio::test]
    async fn lookup_retries_then_finds() {
        let s = Store::new();
        let s2 = s.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            s2.insert(fp(7), Instant::now());
        });
        assert!(s.lookup(&(Ipv4Addr::new(10, 0, 0, 1), 7)).await.is_some());
        assert!(s.lookup(&(Ipv4Addr::new(10, 0, 0, 1), 8)).await.is_none());
    }
}
