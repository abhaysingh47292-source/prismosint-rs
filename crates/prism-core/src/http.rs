use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::redirect::Policy;
use reqwest::{Client, Method};
use tokio::sync::Mutex;
use url::Url;

use crate::error::{PrismError, Result};
use crate::security::{validate_url_egress, MAX_REDIRECT_HOPS, MAX_RESPONSE_BYTES};

#[derive(Debug, Clone)]
pub struct HttpResponseData {
    pub url: String,
    pub requested_url: String,
    pub status_code: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
    pub redirect_chain: Vec<String>,
    pub content_type: String,
}

impl HttpResponseData {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

struct Bucket {
    tokens: f64,
    last: Instant,
}

#[derive(Clone)]
pub struct HostRateLimiter {
    rate: f64,
    burst: f64,
    buckets: Arc<Mutex<HashMap<String, Bucket>>>,
}

impl HostRateLimiter {
    pub fn new(rate_per_sec: f64) -> Self {
        let rate = rate_per_sec.max(0.1);
        Self {
            rate,
            burst: rate.max(1.0),
            buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub async fn acquire(&self, host: &str) {
        let sleep_dur = {
            let mut map = self.buckets.lock().await;
            let now = Instant::now();
            let entry = map.entry(host.to_ascii_lowercase()).or_insert(Bucket {
                tokens: self.burst,
                last: now,
            });
            let elapsed = now.duration_since(entry.last).as_secs_f64();
            entry.tokens = (entry.tokens + elapsed * self.rate).min(self.burst);
            entry.last = now;
            if entry.tokens >= 1.0 {
                entry.tokens -= 1.0;
                Duration::ZERO
            } else {
                let wait = (1.0 - entry.tokens) / self.rate;
                entry.tokens = 0.0;
                Duration::from_secs_f64(wait)
            }
        };
        if !sleep_dur.is_zero() {
            tokio::time::sleep(sleep_dur).await;
        }
    }
}

struct CircuitState {
    failures: usize,
    opened_at: Option<Instant>,
}

#[derive(Clone)]
pub struct HostCircuitBreaker {
    threshold: usize,
    recovery: Duration,
    states: Arc<Mutex<HashMap<String, CircuitState>>>,
}

impl HostCircuitBreaker {
    pub fn new(threshold: usize, recovery_secs: u64) -> Self {
        Self {
            threshold: threshold.max(1),
            recovery: Duration::from_secs(recovery_secs),
            states: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub async fn check(&self, host: &str) -> Result<()> {
        let mut map = self.states.lock().await;
        let key = host.to_ascii_lowercase();
        if let Some(state) = map.get_mut(&key) {
            if let Some(opened) = state.opened_at {
                if opened.elapsed() >= self.recovery {
                    state.opened_at = None;
                    state.failures = 0;
                    return Ok(());
                }
                return Err(PrismError::CircuitOpen(key));
            }
        }
        Ok(())
    }

    pub async fn record_success(&self, host: &str) {
        let mut map = self.states.lock().await;
        if let Some(state) = map.get_mut(&host.to_ascii_lowercase()) {
            state.failures = 0;
            state.opened_at = None;
        }
    }

    pub async fn record_failure(&self, host: &str) {
        let mut map = self.states.lock().await;
        let state = map
            .entry(host.to_ascii_lowercase())
            .or_insert(CircuitState {
                failures: 0,
                opened_at: None,
            });
        state.failures += 1;
        if state.failures >= self.threshold && state.opened_at.is_none() {
            state.opened_at = Some(Instant::now());
        }
    }
}

#[derive(Clone)]
pub struct SafeHttpClient {
    client: Client,
    rate_limiter: HostRateLimiter,
    breaker: HostCircuitBreaker,
    max_redirects: usize,
    max_bytes: usize,
    max_retries: usize,
    backoff_base_ms: u64,
    skip_ssrf_for_mock: bool,
}

impl SafeHttpClient {
    pub fn new(timeout_secs: f64, per_host_rps: f64, proxy_url: Option<&str>) -> Result<Self> {
        let mut builder = Client::builder()
            .timeout(Duration::from_secs_f64(timeout_secs.max(0.5)))
            .redirect(Policy::none())
            .user_agent("PrismOSINT-RS/0.1 (+defensive-passive-audit; contact=local)");
        if let Some(proxy) = proxy_url.filter(|p| !p.trim().is_empty()) {
            builder =
                builder
                    .proxy(reqwest::Proxy::all(proxy).map_err(|e| {
                        PrismError::InvalidInput(format!("invalid proxy URL: {e}"))
                    })?);
        }
        let client = builder
            .build()
            .map_err(|e| PrismError::Transport(format!("failed building HTTP client: {e}")))?;
        Ok(Self {
            client,
            rate_limiter: HostRateLimiter::new(per_host_rps),
            breaker: HostCircuitBreaker::new(3, 60),
            max_redirects: MAX_REDIRECT_HOPS,
            max_bytes: MAX_RESPONSE_BYTES,
            max_retries: 2,
            backoff_base_ms: 150,
            skip_ssrf_for_mock: false,
        })
    }

    /// Test-only helper for hitting an ephemeral local `127.0.0.1:0` mock server.
    pub fn for_local_mock_tests() -> Result<Self> {
        let mut client = Self::new(5.0, 100.0, None)?;
        client.skip_ssrf_for_mock = true;
        client.backoff_base_ms = 10;
        Ok(client)
    }

    async fn guard_egress(&self, raw: &str) -> Result<()> {
        if self.skip_ssrf_for_mock {
            let parsed = Url::parse(raw).map_err(|e| PrismError::SsrfBlocked {
                url: raw.to_string(),
                reason: e.to_string(),
            })?;
            if !matches!(parsed.scheme(), "http" | "https") {
                return Err(PrismError::SsrfBlocked {
                    url: raw.to_string(),
                    reason: format!("scheme '{}' is forbidden", parsed.scheme()),
                });
            }
            return Ok(());
        }
        validate_url_egress(raw).await?;
        Ok(())
    }

    pub async fn request(
        &self,
        url: &str,
        method: &str,
        headers: Option<&BTreeMap<String, String>>,
        body: Option<Vec<u8>>,
        follow_redirects: bool,
        max_bytes: Option<usize>,
    ) -> Result<HttpResponseData> {
        let byte_limit = max_bytes
            .map(|b| b.min(self.max_bytes))
            .unwrap_or(self.max_bytes);
        let mut current_url = url.to_string();
        let mut current_method = method.to_ascii_uppercase();
        let mut current_body = body;
        let mut redirect_chain = Vec::new();

        for _hop in 0..=self.max_redirects {
            self.guard_egress(&current_url).await?;
            let host = Url::parse(&current_url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_string))
                .unwrap_or_default();

            self.breaker.check(&host).await?;
            self.rate_limiter.acquire(&host).await;

            let resp = self
                .send_with_retry(
                    &host,
                    &current_url,
                    &current_method,
                    headers,
                    current_body.clone(),
                    byte_limit,
                )
                .await?;

            if follow_redirects && matches!(resp.status_code, 301 | 302 | 303 | 307 | 308) {
                if let Some(location) = resp.headers.get("location") {
                    let base = Url::parse(&current_url)
                        .map_err(|e| PrismError::Transport(e.to_string()))?;
                    let next = base
                        .join(location)
                        .map_err(|e| PrismError::Transport(format!("bad redirect URL: {e}")))?
                        .to_string();
                    // Validate redirect target immediately before following.
                    self.guard_egress(&next).await?;
                    redirect_chain.push(current_url);
                    current_url = next;
                    if matches!(resp.status_code, 301..=303) {
                        current_method = "GET".to_string();
                        current_body = None;
                    }
                    continue;
                }
            }

            return Ok(HttpResponseData {
                url: current_url,
                requested_url: url.to_string(),
                status_code: resp.status_code,
                content_type: resp
                    .headers
                    .get("content-type")
                    .cloned()
                    .unwrap_or_default(),
                headers: resp.headers,
                body: resp.body,
                redirect_chain,
            });
        }

        Err(PrismError::Transport(format!(
            "exceeded max redirect hops ({}) for '{url}'",
            self.max_redirects
        )))
    }

    async fn send_with_retry(
        &self,
        host: &str,
        url: &str,
        method_str: &str,
        headers: Option<&BTreeMap<String, String>>,
        body: Option<Vec<u8>>,
        byte_limit: usize,
    ) -> Result<RawResp> {
        let method = Method::from_bytes(method_str.as_bytes())
            .map_err(|e| PrismError::InvalidInput(format!("invalid HTTP method: {e}")))?;
        let mut hmap = HeaderMap::new();
        if let Some(hdrs) = headers {
            for (k, v) in hdrs {
                if let (Ok(name), Ok(val)) = (
                    HeaderName::from_bytes(k.as_bytes()),
                    HeaderValue::from_str(v),
                ) {
                    hmap.insert(name, val);
                }
            }
        }

        let mut last_err = String::new();
        for attempt in 0..=self.max_retries {
            let mut req = self
                .client
                .request(method.clone(), url)
                .headers(hmap.clone());
            if let Some(b) = body.clone() {
                if method != Method::GET && method != Method::HEAD {
                    req = req.body(b);
                }
            }
            match req.send().await {
                Ok(mut resp) => {
                    let status = resp.status().as_u16();
                    if matches!(status, 429 | 502 | 503 | 504) && attempt < self.max_retries {
                        self.breaker.record_failure(host).await;
                        let delay = self.backoff_base_ms * (1_u64 << attempt);
                        tokio::time::sleep(Duration::from_millis(delay)).await;
                        continue;
                    }
                    let mut out_headers = BTreeMap::new();
                    for (k, v) in resp.headers() {
                        if let Ok(s) = v.to_str() {
                            out_headers.insert(k.as_str().to_ascii_lowercase(), s.to_string());
                        }
                    }
                    let mut data = Vec::new();
                    while let Some(chunk) = resp
                        .chunk()
                        .await
                        .map_err(|e| PrismError::Transport(e.to_string()))?
                    {
                        if data.len() + chunk.len() > byte_limit {
                            return Err(PrismError::Transport(format!(
                                "response exceeded byte cap ({byte_limit} bytes) for '{url}'"
                            )));
                        }
                        data.extend_from_slice(&chunk);
                    }
                    self.breaker.record_success(host).await;
                    return Ok(RawResp {
                        status_code: status,
                        headers: out_headers,
                        body: data,
                    });
                }
                Err(err) => {
                    last_err = err.to_string();
                    self.breaker.record_failure(host).await;
                    if attempt < self.max_retries {
                        let delay = self.backoff_base_ms * (1_u64 << attempt);
                        tokio::time::sleep(Duration::from_millis(delay)).await;
                    }
                }
            }
        }
        Err(PrismError::Transport(format!(
            "request failed for '{url}': {last_err}"
        )))
    }
}

struct RawResp {
    status_code: u16,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}
