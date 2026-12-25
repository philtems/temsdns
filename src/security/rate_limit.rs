use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use ipnetwork::IpNetwork;

/// Politique de débit appliquée à un client individuel.
#[derive(Debug, Clone, Copy)]
pub enum RatePolicy {
    Unlimited,
    Limited {
        rate_per_second: f64,
        burst: u32,
        max_delay: Duration,
        cooldown: Duration,
    },
}

impl Default for RatePolicy {
    fn default() -> Self {
        RatePolicy::Unlimited
    }
}

/// Règle CIDR : la politique s'applique individuellement à chaque IP cliente
/// contenue dans le réseau, jamais globalement à la plage.
#[derive(Debug, Clone)]
pub struct RateRule {
    pub network: IpNetwork,
    pub policy: RatePolicy,
}

#[derive(Debug, Clone)]
pub struct RateLimiterConfig {
    pub enabled: bool,
    pub default_policy: RatePolicy,
    pub rules: Vec<RateRule>,
    pub ipv6_prefix: u8,
    pub max_buckets: usize,
}

impl Default for RateLimiterConfig {
    fn default() -> Self {
        RateLimiterConfig {
            enabled: false,
            default_policy: RatePolicy::Unlimited,
            rules: Vec::new(),
            ipv6_prefix: 64,
            max_buckets: 100_000,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryDecision {
    Allow,
    Delay(Duration),
    Refuse,
}

impl QueryDecision {
    pub fn is_refused(&self) -> bool {
        matches!(self, QueryDecision::Refuse)
    }
}

struct Bucket {
    tokens: f64,
    last_refill: Instant,
    blocked_until: Option<Instant>,
}

pub struct RateLimiter {
    config: RateLimiterConfig,
    rules: Vec<RateRule>,
    buckets: Mutex<HashMap<IpAddr, Bucket>>,
}

impl RateLimiter {
    pub fn new(config: RateLimiterConfig) -> Self {
        let mut rules = config.rules.clone();
        // Trie par préfixe le plus long d'abord ; le tri stable conserve
        // l'ordre de déclaration à spécificité égale.
        rules.sort_by(|a, b| b.network.prefix().cmp(&a.network.prefix()));
        RateLimiter {
            config,
            rules,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    pub fn enabled(&self) -> bool {
        self.config.enabled
    }

    pub fn bucket_count(&self) -> usize {
        self.buckets.lock().unwrap().len()
    }

    /// Renvoie la politique applicable à une IP : règle CIDR la plus
    /// spécifique, sinon politique par défaut.
    pub fn policy_for(&self, ip: IpAddr) -> RatePolicy {
        for rule in &self.rules {
            if rule.network.contains(ip) {
                return rule.policy;
            }
        }
        self.config.default_policy
    }

    pub fn check(&self, ip: IpAddr) -> QueryDecision {
        self.check_at(ip, Instant::now())
    }

    fn check_at(&self, ip: IpAddr, now: Instant) -> QueryDecision {
        if !self.config.enabled {
            return QueryDecision::Allow;
        }

        let policy = self.policy_for(ip);
        let (rate_per_second, burst, max_delay, cooldown) = match policy {
            RatePolicy::Unlimited => return QueryDecision::Allow,
            RatePolicy::Limited {
                rate_per_second,
                burst,
                max_delay,
                cooldown,
            } => (rate_per_second, burst, max_delay, cooldown),
        };

        if rate_per_second <= 0.0 || burst == 0 {
            return QueryDecision::Refuse;
        }

        let key = self.client_key(ip);
        let mut buckets = self.buckets.lock().unwrap();

        if !buckets.contains_key(&key) && buckets.len() >= self.config.max_buckets {
            self.evict_idle(&mut buckets, now);
            if buckets.len() >= self.config.max_buckets {
                self.evict_oldest(&mut buckets);
            }
        }

        let bucket = buckets.entry(key).or_insert_with(|| Bucket {
            tokens: burst as f64,
            last_refill: now,
            blocked_until: None,
        });

        if let Some(until) = bucket.blocked_until {
            if now < until {
                return QueryDecision::Refuse;
            }
            bucket.blocked_until = None;
        }

        let elapsed = now.saturating_duration_since(bucket.last_refill);
        let refill = elapsed.as_secs_f64() * rate_per_second;
        bucket.tokens = (bucket.tokens + refill).min(burst as f64);
        bucket.last_refill = now;

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            return QueryDecision::Allow;
        }

        let wait_seconds = (1.0 - bucket.tokens) / rate_per_second;
        let wait = Duration::from_secs_f64(wait_seconds.max(0.0));

        if wait <= max_delay {
            // Réserve le jeton futur : la requête sera servie après `wait`.
            bucket.tokens -= 1.0;
            QueryDecision::Delay(wait)
        } else {
            bucket.tokens = 0.0;
            if !cooldown.is_zero() {
                bucket.blocked_until = Some(now + cooldown);
            }
            QueryDecision::Refuse
        }
    }

    fn client_key(&self, ip: IpAddr) -> IpAddr {
        match ip {
            IpAddr::V4(v4) => IpAddr::V4(v4),
            IpAddr::V6(v6) => {
                let prefix = self.config.ipv6_prefix.min(128);
                if prefix >= 128 {
                    return IpAddr::V6(v6);
                }
                let mask = if prefix == 0 {
                    0u128
                } else {
                    !0u128 << (128 - prefix)
                };
                let value = u128::from(v6) & mask;
                IpAddr::V6(Ipv6Addr::from(value))
            }
        }
    }

    fn evict_idle(&self, buckets: &mut HashMap<IpAddr, Bucket>, now: Instant) {
        buckets.retain(|_, bucket| {
            let idle = now.saturating_duration_since(bucket.last_refill) < Duration::from_secs(300);
            let blocked = bucket.blocked_until.map(|u| u > now).unwrap_or(false);
            idle || blocked
        });
    }

    fn evict_oldest(&self, buckets: &mut HashMap<IpAddr, Bucket>) {
        if let Some(oldest) = buckets
            .iter()
            .min_by_key(|(_, bucket)| bucket.last_refill)
            .map(|(ip, _)| *ip)
        {
            buckets.remove(&oldest);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    fn limited(rate: f64, burst: u32, max_delay_ms: u64, cooldown_ms: u64) -> RatePolicy {
        RatePolicy::Limited {
            rate_per_second: rate,
            burst,
            max_delay: Duration::from_millis(max_delay_ms),
            cooldown: Duration::from_millis(cooldown_ms),
        }
    }

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    #[test]
    fn range_rule_applies_individually_to_each_client_ip() {
        let limiter = RateLimiter::new(RateLimiterConfig {
            enabled: true,
            default_policy: RatePolicy::Unlimited,
            rules: vec![RateRule {
                network: IpNetwork::from_str("192.168.1.0/24").unwrap(),
                policy: limited(1.0, 1, 0, 0),
            }],
            ipv6_prefix: 64,
            max_buckets: 100,
        });

        let now = Instant::now();
        let client_a = ip("192.168.1.10");
        let client_b = ip("192.168.1.11");

        assert_eq!(limiter.check_at(client_a, now), QueryDecision::Allow);
        assert_eq!(limiter.check_at(client_a, now), QueryDecision::Refuse);
        // Client B possède son propre seau et n'est pas affecté par A.
        assert_eq!(limiter.check_at(client_b, now), QueryDecision::Allow);
        assert_eq!(limiter.check_at(client_b, now), QueryDecision::Refuse);
    }

    #[test]
    fn most_specific_rule_wins() {
        let limiter = RateLimiter::new(RateLimiterConfig {
            enabled: true,
            default_policy: RatePolicy::Unlimited,
            rules: vec![
                RateRule {
                    network: IpNetwork::from_str("192.168.1.0/24").unwrap(),
                    policy: limited(1.0, 1, 0, 0),
                },
                RateRule {
                    network: IpNetwork::from_str("192.168.1.50/32").unwrap(),
                    policy: limited(100.0, 10, 0, 0),
                },
            ],
            ipv6_prefix: 64,
            max_buckets: 100,
        });

        let now = Instant::now();
        let privileged = ip("192.168.1.50");
        for _ in 0..10 {
            assert_eq!(limiter.check_at(privileged, now), QueryDecision::Allow);
        }
        assert_eq!(limiter.check_at(privileged, now), QueryDecision::Refuse);

        let other = ip("192.168.1.51");
        assert_eq!(limiter.check_at(other, now), QueryDecision::Allow);
        assert_eq!(limiter.check_at(other, now), QueryDecision::Refuse);
    }

    #[test]
    fn excess_is_delayed_then_refused() {
        let limiter = RateLimiter::new(RateLimiterConfig {
            enabled: true,
            default_policy: limited(10.0, 1, 250, 0),
            rules: Vec::new(),
            ipv6_prefix: 64,
            max_buckets: 100,
        });
        let now = Instant::now();
        let client = ip("198.51.100.1");

        assert_eq!(limiter.check_at(client, now), QueryDecision::Allow);
        match limiter.check_at(client, now) {
            QueryDecision::Delay(delay) => {
                assert!(delay > Duration::from_millis(80));
                assert!(delay <= Duration::from_millis(250));
            }
            other => panic!("expected delay, got {:?}", other),
        }
        match limiter.check_at(client, now) {
            QueryDecision::Delay(delay) => {
                assert!(delay > Duration::from_millis(150));
                assert!(delay <= Duration::from_millis(250));
            }
            other => panic!("expected second delay, got {:?}", other),
        }
        // Après plusieurs réservations, le délai dépasse le plafond.
        assert_eq!(limiter.check_at(client, now), QueryDecision::Refuse);
    }

    #[test]
    fn ipv6_clients_are_grouped_by_prefix() {
        let limiter = RateLimiter::new(RateLimiterConfig {
            enabled: true,
            default_policy: limited(1.0, 1, 0, 0),
            rules: Vec::new(),
            ipv6_prefix: 64,
            max_buckets: 100,
        });
        let now = Instant::now();
        let a = ip("2001:db8:1:2::1");
        let b = ip("2001:db8:1:2::abcd");
        let c = ip("2001:db8:1:3::1");

        assert_eq!(limiter.check_at(a, now), QueryDecision::Allow);
        assert_eq!(limiter.check_at(b, now), QueryDecision::Refuse);
        assert_eq!(limiter.check_at(c, now), QueryDecision::Allow);
    }

    #[test]
    fn unlimited_rule_and_disabled_limiter_allow_everything() {
        let mut limiter = RateLimiter::new(RateLimiterConfig {
            enabled: true,
            default_policy: limited(1.0, 1, 0, 0),
            rules: vec![RateRule {
                network: IpNetwork::from_str("10.0.0.0/8").unwrap(),
                policy: RatePolicy::Unlimited,
            }],
            ipv6_prefix: 64,
            max_buckets: 100,
        });
        let now = Instant::now();
        let exempt = ip("10.1.2.3");
        for _ in 0..20 {
            assert_eq!(limiter.check_at(exempt, now), QueryDecision::Allow);
        }

        limiter.config.enabled = false;
        let limited = ip("198.51.100.1");
        for _ in 0..20 {
            assert_eq!(limiter.check_at(limited, now), QueryDecision::Allow);
        }
    }
}
