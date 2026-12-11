//! Shared server state and the in-memory rate limiter.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sqlx::PgPool;

use crate::config::Config;
use crate::mail::Mailer;

pub struct RateLimiter {
    buckets: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl RateLimiter {
    pub fn new() -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// True when the request is allowed. The bucket keeps at most `limit`
    /// timestamps in the window, so memory stays bounded.
    pub fn allow(&self, key: &str, limit: usize, window: Duration) -> bool {
        let now = Instant::now();
        let mut buckets = self.buckets.lock().unwrap_or_else(|p| p.into_inner());
        let bucket = buckets.entry(key.to_string()).or_default();
        while bucket
            .front()
            .is_some_and(|at| now.duration_since(*at) > window)
        {
            bucket.pop_front();
        }
        if bucket.len() >= limit {
            return false;
        }
        bucket.push_back(now);
        // Keep the map from growing without bound under unique-IP floods.
        if buckets.len() > 20_000 {
            buckets.retain(|_, queue| {
                queue
                    .back()
                    .is_some_and(|at| now.duration_since(*at) < Duration::from_secs(3600))
            });
        }
        true
    }
}

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub limiter: Arc<RateLimiter>,
    pub mailer: Arc<Option<Mailer>>,
    pub config: Arc<Config>,
}

impl AppState {
    pub fn new(pool: PgPool, config: Config, mailer: Option<Mailer>) -> Self {
        Self {
            pool,
            limiter: Arc::new(RateLimiter::new()),
            mailer: Arc::new(mailer),
            config: Arc::new(config),
        }
    }
}
