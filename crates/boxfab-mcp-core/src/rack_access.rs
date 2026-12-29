//! Pluggable data-plane rack resolution and built-in API-key rack discovery.
//!
//! [`RackAccessResolver`] decouples [`crate::client::RackClient`] from the authentication
//! strategy used to locate and authenticate against a tenant's rack:
//! - [`ApiKeyRackResolver`] (built into this crate) supports direct `BOXFAB_RACK_URL` overrides
//!   (zero control-plane calls) and automatic rack discovery via `GET {control_url}/v1/racks`
//!   cached for [`RACK_DISCOVERY_TTL`] with per-key singleflight coalescing and transport-error
//!   eviction.
//! - Hosted multi-tenant servers can plug in custom [`RackAccessResolver`] implementations (for
//!   example, OAuth 2.1 bearer exchange and short-lived rack-token caching) without duplicating
//!   any tool or client logic.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, Instant};

use reqwest::{Client, Method, StatusCode};
use serde::{Deserialize, Serialize};

use crate::client::{encode_query_value, send_typed};
use crate::config::{RedactedSecret, RequestAuth, normalize_base_url};
use crate::error::ToolError;

/// Boxed `Send` future returned by [`RackAccessResolver::resolve`].
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Maximum number of cached rack discovery entries retained in memory.
pub const MAX_CACHE_ENTRIES: usize = 2048;

/// Cache TTL for `GET /v1/racks` dynamic rack discovery.
pub const RACK_DISCOVERY_TTL: Duration = Duration::from_secs(300);

// ---------------------------------------------------------------------------
// Control-Plane Rack Discovery Wire Types
// ---------------------------------------------------------------------------

/// A leased rack endpoint returned by `GET /v1/racks`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct RackDiscoveryEntryWire {
    pub rack_id: String,
    #[serde(default)]
    pub endpoint_domain: String,
    pub rack_url: String,
    #[serde(default)]
    pub connected: bool,
}

/// Response payload from `GET /v1/racks`.
#[derive(Debug, Clone, Deserialize)]
pub struct RackDiscoveryResponseWire {
    pub tenant_id: String,
    #[serde(default)]
    pub default_rack_id: Option<String>,
    #[serde(default)]
    pub default_rack_url: Option<String>,
    #[serde(default)]
    pub racks: Vec<RackDiscoveryEntryWire>,
}

// ---------------------------------------------------------------------------
// Redacted Cache Key & Resolved Access
// ---------------------------------------------------------------------------

/// Cache key storing only the BLAKE3 digest of the caller bearer token — never the raw token.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct RackCacheKey {
    token_hash: [u8; 32],
    tenant_id: Option<String>,
    rack_id: Option<String>,
    placement: Option<String>,
}

impl RackCacheKey {
    /// Builds a cache key from a caller bearer secret and optional routing/placement scopes.
    pub fn new(
        caller_token: &RedactedSecret,
        tenant_id: Option<&str>,
        rack_id: Option<&str>,
        placement: Option<&str>,
    ) -> Self {
        let token_hash = *blake3::hash(caller_token.expose().as_bytes()).as_bytes();
        Self {
            token_hash,
            tenant_id: normalize_opt(tenant_id),
            rack_id: normalize_opt(rack_id),
            placement: normalize_opt(placement).map(|p| p.to_ascii_lowercase()),
        }
    }

    /// Returns a copy of this cache key scoped to a concrete `rack_id`.
    pub fn with_rack_id(&self, rack_id: Option<&str>) -> Self {
        Self {
            token_hash: self.token_hash,
            tenant_id: self.tenant_id.clone(),
            rack_id: normalize_opt(rack_id),
            placement: self.placement.clone(),
        }
    }

    /// Returns the BLAKE3 digest of the caller token.
    pub fn token_hash(&self) -> &[u8; 32] {
        &self.token_hash
    }

    /// Returns the normalized optional tenant scope.
    pub fn tenant_id(&self) -> Option<&str> {
        self.tenant_id.as_deref()
    }

    /// Returns the normalized optional rack ID scope.
    pub fn rack_id(&self) -> Option<&str> {
        self.rack_id.as_deref()
    }

    /// Returns the normalized optional placement scope.
    pub fn placement(&self) -> Option<&str> {
        self.placement.as_deref()
    }
}

impl fmt::Debug for RackCacheKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RackCacheKey")
            .field("token_hash", &"<blake3>")
            .field("tenant_id", &self.tenant_id)
            .field("rack_id", &self.rack_id)
            .field("placement", &self.placement)
            .finish()
    }
}

/// Resolved direct rack target URL and bearer token for a single data-plane HTTP call.
#[derive(Debug, Clone)]
pub struct ResolvedRackAccess {
    /// Resolved tenant ID when known from discovery or caller auth.
    pub tenant_id: Option<String>,
    /// Resolved target rack ID when known from discovery or caller auth.
    pub rack_id: Option<String>,
    /// Target rack Native API base URL (normalized, no trailing slash).
    pub rack_url: String,
    /// Bearer token to present to the target rack.
    pub rack_bearer: Option<RedactedSecret>,
    /// Cache key associated with this resolution (used to evict on transport or auth errors).
    pub cache_key: Option<RackCacheKey>,
    /// True when `rack_bearer` is a short-lived minted rack token eligible for single-retry 401
    /// self-healing.
    pub is_minted_rack_token: bool,
}

/// Strategy trait that resolves `(rack_url, rack_bearer)` for data-plane tool calls.
pub trait RackAccessResolver: fmt::Debug + Send + Sync {
    /// Resolves the direct rack endpoint and bearer token for `auth`.
    fn resolve<'a>(
        &'a self,
        auth: &'a RequestAuth,
        force_refresh: bool,
    ) -> BoxFuture<'a, Result<ResolvedRackAccess, ToolError>>;

    /// Evicts cached rack bearer entries matching `failed_bearer` (used for 401 self-heal on
    /// short-lived minted rack tokens).
    fn evict_for_token_and_bearer(&self, _key: &RackCacheKey, _failed_bearer: &RedactedSecret) {}

    /// Evicts cached entries matching `failed_rack_url` after an upstream rack transport failure
    /// so subsequent calls re-discover the live rack URL.
    fn evict_for_token_and_url(&self, _key: &RackCacheKey, _failed_rack_url: &str) {}
}

// ---------------------------------------------------------------------------
// Default API-Key Rack Resolver (`BOXFAB_RACK_URL` override or `GET /v1/racks`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct CachedDiscoveryEntry {
    tenant_id: Option<String>,
    rack_id: Option<String>,
    rack_url: String,
    expires_at: Instant,
}

type InflightLockMap = HashMap<RackCacheKey, Weak<tokio::sync::Mutex<()>>>;

/// Default [`RackAccessResolver`] for local `stdio` and API-key callers.
///
/// - When `rack_url_override` is configured, routes directly to that rack URL with zero
///   control-plane calls.
/// - Otherwise discovers the tenant's leased rack via `GET {control_url}/v1/racks` (cached for
///   300 s with per-key singleflight coalescing and automatic eviction on rack transport errors).
#[derive(Clone)]
pub struct ApiKeyRackResolver {
    control_url: String,
    rack_url_override: Option<String>,
    http: Client,
    entries: Arc<RwLock<HashMap<RackCacheKey, CachedDiscoveryEntry>>>,
    max_entries: usize,
    inflight: Arc<Mutex<InflightLockMap>>,
}

impl fmt::Debug for ApiKeyRackResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let entry_count = self.entries.read().map(|g| g.len()).unwrap_or(0);
        let inflight_count = self.inflight.lock().map(|g| g.len()).unwrap_or(0);
        f.debug_struct("ApiKeyRackResolver")
            .field("control_url", &self.control_url)
            .field("rack_url_override", &self.rack_url_override)
            .field("cached_entries", &entry_count)
            .field("max_entries", &self.max_entries)
            .field("inflight_keys", &inflight_count)
            .finish()
    }
}

impl ApiKeyRackResolver {
    /// Creates a resolver targeting `control_url` with an optional static `rack_url_override`.
    pub fn new(control_url: String, rack_url_override: Option<String>, http: Client) -> Self {
        Self::with_capacity(control_url, rack_url_override, http, MAX_CACHE_ENTRIES)
    }

    /// Creates a resolver with an explicit maximum cache entry limit (minimum 1).
    pub fn with_capacity(
        control_url: String,
        rack_url_override: Option<String>,
        http: Client,
        max_entries: usize,
    ) -> Self {
        Self {
            control_url: normalize_base_url(&control_url),
            rack_url_override: rack_url_override
                .map(|u| normalize_base_url(&u))
                .filter(|u| !u.is_empty()),
            http,
            entries: Arc::new(RwLock::new(HashMap::new())),
            max_entries: max_entries.max(1),
            inflight: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Returns the number of cached discovery entries.
    pub fn cache_len(&self) -> usize {
        self.entries.read().map(|g| g.len()).unwrap_or(0)
    }

    fn get_valid(&self, key: &RackCacheKey) -> Option<CachedDiscoveryEntry> {
        let now = Instant::now();
        let guard = self.entries.read().ok()?;
        let entry = guard.get(key)?;
        if entry.expires_at > now {
            Some(entry.clone())
        } else {
            None
        }
    }

    fn insert_with_rack_alias(&self, key: RackCacheKey, value: CachedDiscoveryEntry) {
        let Ok(mut guard) = self.entries.write() else {
            return;
        };
        let alias_key = if key.rack_id.is_none() {
            value
                .rack_id
                .as_deref()
                .map(|rid| key.with_rack_id(Some(rid)))
        } else {
            None
        };
        Self::insert_locked(&mut guard, self.max_entries, key, value.clone());
        if let Some(alias) = alias_key {
            Self::insert_locked(&mut guard, self.max_entries, alias, value);
        }
    }

    fn insert_locked(
        guard: &mut HashMap<RackCacheKey, CachedDiscoveryEntry>,
        max_entries: usize,
        key: RackCacheKey,
        value: CachedDiscoveryEntry,
    ) {
        let now = Instant::now();
        if guard.len() >= max_entries && !guard.contains_key(&key) {
            guard.retain(|_, v| v.expires_at > now);
        }
        if guard.len() >= max_entries
            && !guard.contains_key(&key)
            && let Some(soonest_key) = guard
                .iter()
                .min_by_key(|(_, v)| v.expires_at)
                .map(|(k, _)| k.clone())
        {
            guard.remove(&soonest_key);
        }
        guard.insert(key, value);
    }

    fn acquire_key_lock(&self, key: &RackCacheKey) -> Arc<tokio::sync::Mutex<()>> {
        let mut guard = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = guard.get(key).and_then(Weak::upgrade) {
            return existing;
        }
        if guard.len() >= 64 {
            guard.retain(|_, weak| weak.strong_count() > 0);
        }
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        guard.insert(key.clone(), Arc::downgrade(&lock));
        lock
    }

    async fn resolve_inner(
        &self,
        auth: &RequestAuth,
        force_refresh: bool,
    ) -> Result<ResolvedRackAccess, ToolError> {
        let Some(caller_token) = auth.rack_bearer.as_ref() else {
            if let Some(ref override_url) = self.rack_url_override {
                return Ok(ResolvedRackAccess {
                    tenant_id: normalize_opt(auth.tenant_id.as_deref()),
                    rack_id: normalize_opt(auth.rack_id.as_deref()),
                    rack_url: override_url.clone(),
                    rack_bearer: None,
                    cache_key: None,
                    is_minted_rack_token: false,
                });
            }
            return Err(ToolError::UpstreamHttp {
                plane: "control",
                status: StatusCode::UNAUTHORIZED,
                upstream_error: Some("unauthorized".to_owned()),
                message: "Bearer token required for rack discovery".to_owned(),
                had_bearer_token: false,
            });
        };

        if let Some(ref override_url) = self.rack_url_override {
            return Ok(ResolvedRackAccess {
                tenant_id: normalize_opt(auth.tenant_id.as_deref()),
                rack_id: normalize_opt(auth.rack_id.as_deref()),
                rack_url: override_url.clone(),
                rack_bearer: Some(caller_token.clone()),
                cache_key: None,
                is_minted_rack_token: false,
            });
        }

        let key = RackCacheKey::new(
            caller_token,
            auth.tenant_id.as_deref(),
            auth.rack_id.as_deref(),
            auth.placement.as_deref(),
        );

        if !force_refresh && let Some(cached) = self.get_valid(&key) {
            return Ok(ResolvedRackAccess {
                tenant_id: cached.tenant_id,
                rack_id: cached.rack_id,
                rack_url: cached.rack_url,
                rack_bearer: Some(caller_token.clone()),
                cache_key: Some(key),
                is_minted_rack_token: false,
            });
        }

        let key_lock = self.acquire_key_lock(&key);
        let _flight_guard = key_lock.lock().await;

        if !force_refresh && let Some(cached) = self.get_valid(&key) {
            return Ok(ResolvedRackAccess {
                tenant_id: cached.tenant_id,
                rack_id: cached.rack_id,
                rack_url: cached.rack_url,
                rack_bearer: Some(caller_token.clone()),
                cache_key: Some(key),
                is_minted_rack_token: false,
            });
        }

        let tenant_id = normalize_opt(auth.tenant_id.as_deref());
        let url = match tenant_id.as_deref() {
            Some(tid) => format!(
                "{}/v1/racks?tenant_id={}",
                self.control_url,
                encode_query_value(tid)
            ),
            None => format!("{}/v1/racks", self.control_url),
        };

        let builder = self
            .http
            .request(Method::GET, &url)
            .bearer_auth(caller_token.expose());
        let discovery: RackDiscoveryResponseWire = send_typed("control", builder, true).await?;

        let (selected_rack_id, selected_rack_url) =
            select_rack_from_discovery(&discovery, auth.rack_id.as_deref())?;
        let resolved_tenant_id = normalize_opt(Some(discovery.tenant_id.as_str())).or(tenant_id);

        self.insert_with_rack_alias(
            key.clone(),
            CachedDiscoveryEntry {
                tenant_id: resolved_tenant_id.clone(),
                rack_id: selected_rack_id.clone(),
                rack_url: selected_rack_url.clone(),
                expires_at: Instant::now() + RACK_DISCOVERY_TTL,
            },
        );

        Ok(ResolvedRackAccess {
            tenant_id: resolved_tenant_id,
            rack_id: selected_rack_id,
            rack_url: selected_rack_url,
            rack_bearer: Some(caller_token.clone()),
            cache_key: Some(key),
            is_minted_rack_token: false,
        })
    }
}

impl RackAccessResolver for ApiKeyRackResolver {
    fn resolve<'a>(
        &'a self,
        auth: &'a RequestAuth,
        force_refresh: bool,
    ) -> BoxFuture<'a, Result<ResolvedRackAccess, ToolError>> {
        Box::pin(self.resolve_inner(auth, force_refresh))
    }

    fn evict_for_token_and_url(&self, key: &RackCacheKey, failed_rack_url: &str) {
        if let Ok(mut guard) = self.entries.write() {
            guard.retain(|k, v| {
                !(k.token_hash == key.token_hash
                    && k.tenant_id == key.tenant_id
                    && k.placement == key.placement
                    && v.rack_url == failed_rack_url)
            });
        }
    }
}

// ---------------------------------------------------------------------------
// Pure Helpers
// ---------------------------------------------------------------------------

/// Trims an optional string and discards blank values.
pub fn normalize_opt(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

/// Selects the target `(rack_id, rack_url)` from a `GET /v1/racks` discovery response.
pub fn select_rack_from_discovery(
    resp: &RackDiscoveryResponseWire,
    requested_rack_id: Option<&str>,
) -> Result<(Option<String>, String), ToolError> {
    if let Some(req_id) = normalize_opt(requested_rack_id) {
        if let Some(entry) = resp.racks.iter().find(|r| r.rack_id == req_id) {
            let url = normalize_base_url(&entry.rack_url);
            if !url.is_empty() {
                return Ok((Some(entry.rack_id.clone()), url));
            }
        }
        let available: Vec<String> = resp.racks.iter().map(|r| r.rack_id.clone()).collect();
        return Err(ToolError::RackNotFound {
            rack_id: req_id,
            available,
        });
    }

    if let Some(ref def_url) = resp.default_rack_url {
        let normalized = normalize_base_url(def_url);
        if !normalized.is_empty() {
            return Ok((resp.default_rack_id.clone(), normalized));
        }
    }

    if let Some(ref def_id) = resp.default_rack_id
        && let Some(entry) = resp.racks.iter().find(|r| &r.rack_id == def_id)
    {
        let normalized = normalize_base_url(&entry.rack_url);
        if !normalized.is_empty() {
            return Ok((Some(entry.rack_id.clone()), normalized));
        }
    }

    if let Some(entry) = resp
        .racks
        .iter()
        .find(|r| r.connected && !normalize_base_url(&r.rack_url).is_empty())
    {
        return Ok((
            Some(entry.rack_id.clone()),
            normalize_base_url(&entry.rack_url),
        ));
    }

    if let Some(entry) = resp
        .racks
        .iter()
        .find(|r| !normalize_base_url(&r.rack_url).is_empty())
    {
        return Ok((
            Some(entry.rack_id.clone()),
            normalize_base_url(&entry.rack_url),
        ));
    }

    Err(ToolError::NoRackAvailable {
        tenant_id: Some(resp.tenant_id.clone()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_key_debug_never_leaks_tokens_and_separates_placement() {
        let fab = RedactedSecret::new("fab_live_secret_api_key_999").expect("fab");
        let shared = RackCacheKey::new(&fab, Some("ten-1"), Some("us-west-1"), Some("shared"));
        let dedicated =
            RackCacheKey::new(&fab, Some("ten-1"), Some("us-west-1"), Some("dedicated"));
        let none = RackCacheKey::new(&fab, Some("ten-1"), Some("us-west-1"), None);

        assert_ne!(shared, dedicated);
        assert_ne!(shared, none);
        assert_ne!(dedicated, none);
        assert_eq!(
            dedicated,
            RackCacheKey::new(&fab, Some("ten-1"), Some("us-west-1"), Some(" DEDICATED "))
        );

        let dbg = format!("{shared:?}");
        assert!(!dbg.contains("fab_live_secret_api_key_999"));
        assert!(dbg.contains("<blake3>"));
    }

    #[test]
    fn select_rack_from_discovery_respects_requested_default_connected_and_errors() {
        let resp = RackDiscoveryResponseWire {
            tenant_id: "ten-1".to_owned(),
            default_rack_id: Some("us-west-1".to_owned()),
            default_rack_url: Some("https://us-west-1.boxfab.dev/".to_owned()),
            racks: vec![
                RackDiscoveryEntryWire {
                    rack_id: "us-west-1".to_owned(),
                    endpoint_domain: "us-west-1.boxfab.dev".to_owned(),
                    rack_url: "https://us-west-1.boxfab.dev/".to_owned(),
                    connected: true,
                },
                RackDiscoveryEntryWire {
                    rack_id: "eu-central-1".to_owned(),
                    endpoint_domain: "eu-central-1.boxfab.dev".to_owned(),
                    rack_url: "https://eu-central-1.boxfab.dev/".to_owned(),
                    connected: true,
                },
            ],
        };

        let (id, url) = select_rack_from_discovery(&resp, None).expect("default");
        assert_eq!(id.as_deref(), Some("us-west-1"));
        assert_eq!(url, "https://us-west-1.boxfab.dev");

        let (id2, url2) =
            select_rack_from_discovery(&resp, Some("eu-central-1")).expect("requested");
        assert_eq!(id2.as_deref(), Some("eu-central-1"));
        assert_eq!(url2, "https://eu-central-1.boxfab.dev");

        let err = select_rack_from_discovery(&resp, Some("unknown-rack")).expect_err("missing");
        assert!(matches!(err, ToolError::RackNotFound { .. }));
    }
}
