// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

use std::sync::Arc;
use std::time::Duration;

pub trait TrafficSource: Send + Sync {

    fn view_json(&self, range: &str) -> Option<Arc<String>>;

    fn poll_interval(&self) -> Duration {
        Duration::from_secs(3)
    }

    fn heartbeat_interval(&self) -> Duration {
        Duration::from_secs(15)
    }

    fn totals(&self) -> (u64, u64);

    fn clear(&self);
}
