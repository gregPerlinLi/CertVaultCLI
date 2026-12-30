//! Remembers the addresses of the server. ureq looks the name up before every request, even when it goes over an open
//! connection, and some name servers take seconds to answer.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ureq::Error;
use ureq::config::Config;
use ureq::http::Uri;
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::NextTimeout;

const KEEP: Duration = Duration::from_secs(300);

type Known = HashMap<String, (Instant, Vec<SocketAddr>)>;

#[derive(Debug, Default)]
pub struct Cached<R = DefaultResolver> {
    inner: Arc<R>,
    known: Arc<Mutex<Known>>,
}

impl<R> Clone for Cached<R> {
    fn clone(&self) -> Self {
        Self { inner: self.inner.clone(), known: self.known.clone() }
    }
}

impl<R> Cached<R> {
    /// After a failure: the computer may be in another network now
    pub fn forget(&self) {
        self.known.lock().expect("no panic while looking up").clear();
    }
}

impl<R: Resolver> Resolver for Cached<R> {
    fn resolve(&self, uri: &Uri, config: &Config, timeout: NextTimeout) -> Result<ResolvedSocketAddrs, Error> {
        let key = format!("{}://{}", uri.scheme_str().unwrap_or_default(), uri.authority().map_or("", |a| a.as_str()));
        // Locked during the lookup, so that requests sent together wait for one answer
        let mut known = self.known.lock().expect("no panic while looking up");
        if let Some((since, addresses)) = known.get(&key)
            && since.elapsed() < KEEP
        {
            let mut result = self.empty();
            addresses.iter().for_each(|a| result.push(*a));
            return Ok(result);
        }
        let result = self.inner.resolve(uri, config, timeout)?;
        known.insert(key, (Instant::now(), result.iter().copied().collect()));
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use ureq::Timeout;
    use ureq::unversioned::transport::time;

    use super::*;

    #[derive(Debug, Default)]
    struct Slow(AtomicUsize);

    impl Resolver for Slow {
        fn resolve(&self, _: &Uri, _: &Config, _: NextTimeout) -> Result<ResolvedSocketAddrs, Error> {
            self.0.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(50));
            let mut result = self.empty();
            result.push("192.0.2.1:443".parse().unwrap());
            Ok(result)
        }
    }

    #[test]
    fn requests_sent_together_share_one_lookup() {
        let dns = Cached::<Slow>::default();
        let config = Config::default();
        let ask = |uri: &str| {
            let timeout = NextTimeout {
                after: time::Duration::NotHappening,
                reason: Timeout::Global,
                per_read: None,
                per_write: None,
            };
            dns.resolve(&uri.parse().unwrap(), &config, timeout).unwrap()[0]
        };
        std::thread::scope(|s| {
            for path in ["a", "b", "c", "d"] {
                s.spawn(move || assert_eq!(ask(&format!("https://vault.example/{path}")).port(), 443));
            }
        });
        assert_eq!(dns.inner.0.load(Ordering::SeqCst), 1);
        ask("https://other.example/");
        assert_eq!(dns.inner.0.load(Ordering::SeqCst), 2);
        dns.forget();
        ask("https://vault.example/a");
        assert_eq!(dns.inner.0.load(Ordering::SeqCst), 3);
    }
}
