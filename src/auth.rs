use super::*;
use axum::http::HeaderMap;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header, errors::ErrorKind};
use serde::Deserialize;
use std::{
    collections::HashMap,
    sync::atomic::{AtomicI64, Ordering},
};
use tokio::sync::Mutex;

pub enum Auth {
    Bearer(String),
    Access(Box<Access>),
}
pub struct Access {
    issuer: String,
    audience: String,
    email: String,
    cache: Mutex<Cache>,
    subject: tokio::sync::OnceCell<String>,
}

fn legacy() -> Result<String> {
    let token = env::var("LAB_TOKEN")?;
    ensure!(token.len() >= 32 && identifier(&token));
    Ok(token)
}

impl Auth {
    pub fn load() -> Result<Self> {
        match env::var("LAB_AUTH_MODE")?.as_str() {
            "bearer" => Ok(Self::Bearer(legacy()?)),
            "cloudflare" => {
                let issuer = env::var("LAB_CF_ISSUER")?;
                let team = issuer
                    .strip_prefix("https://")
                    .and_then(|s| s.strip_suffix(".cloudflareaccess.com"))
                    .context("issuer")?;
                ensure!(
                    (1..=63).contains(&team.len())
                        && !team.starts_with('-')
                        && !team.ends_with('-')
                        && team
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                );
                let audience = env::var("LAB_CF_AUDIENCE")?;
                ensure!(audience.len() == 64 && audience.bytes().all(|b| b.is_ascii_hexdigit()));
                let email = env::var("LAB_CF_ALLOWED_EMAIL")?;
                let (local, domain) = email.split_once('@').context("email")?;
                ensure!(
                    !local.is_empty()
                        && !domain.is_empty()
                        && !domain.contains('@')
                        && email.len() <= 254
                        && email.bytes().all(|b| b.is_ascii_graphic())
                );
                Ok(Self::Access(Box::new(Access {
                    issuer,
                    audience,
                    email,
                    cache: Mutex::default(),
                    subject: Default::default(),
                })))
            }
            _ => anyhow::bail!("mode"),
        }
    }

    // Only the offline command may adopt a nonempty bearer database.
    pub fn owner(&self, c: &Connection, cmd: &str) -> Result<String> {
        let binding = c
            .query_row(
                "SELECT principal,owner FROM access_binding WHERE id=1",
                [],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
            )
            .optional()?;
        let cf = match self {
            Self::Bearer(token) => {
                ensure!(cmd.is_empty() && binding.is_none());
                return Ok(hash(token.as_bytes()));
            }
            Self::Access(cf) => cf,
        };
        let principal = hash(
            json!(["access-v1", cf.issuer, cf.audience, cf.email])
                .to_string()
                .as_bytes(),
        );
        if let Some((stored, owner)) = binding {
            ensure!(stored == principal);
            if cmd == "--unbind-cloudflare" {
                ensure!(hash(legacy()?.as_bytes()) == owner);
                c.execute("DELETE FROM access_binding WHERE id=1", [])?;
            } else {
                ensure!(cmd.is_empty());
            }
            return Ok(owner);
        }
        let owner = match cmd {
            "--bind-cloudflare" => hash(legacy()?.as_bytes()),
            "" => principal.clone(),
            _ => anyhow::bail!("command"),
        };
        let mismatched:bool=c.query_row(
            "SELECT EXISTS(SELECT 1 FROM tasks WHERE owner IS NOT ?1 UNION ALL SELECT 1 FROM subs WHERE owner IS NOT ?1)",
            [&owner],|r|r.get(0))?;
        ensure!(!mismatched);
        c.execute(
            "INSERT INTO access_binding(id,principal,owner) VALUES(1,?,?)",
            params![principal, owner],
        )?;
        Ok(owner)
    }

    pub async fn check(&self, h: &HeaderMap, lab: &Lab) -> Result<(), StatusCode> {
        let result = match self {
            Self::Bearer(token) => {
                let mut values = h.get_all("authorization").iter();
                if values.next().is_some_and(|v| {
                    bool::from(v.as_bytes().ct_eq(format!("Bearer {token}").as_bytes()))
                }) && values.next().is_none()
                {
                    Ok(())
                } else {
                    Err("invalid_bearer")
                }
            }
            Self::Access(cf) => cf.check(h, lab).await,
        };
        result.map_err(|reason| {
            // Bound diagnostics even for unauthenticated traffic.
            static LAST: AtomicI64 = AtomicI64::new(0);
            let second = jiff::Timestamp::now().as_second();
            if LAST.swap(second, Ordering::Relaxed) != second {
                tracing::warn!(reason, "authentication rejected");
            }
            match reason {
                "denied_identity" => StatusCode::FORBIDDEN,
                "jwks_unavailable" | "binding_unavailable" => StatusCode::SERVICE_UNAVAILABLE,
                _ => StatusCode::UNAUTHORIZED,
            }
        })
    }
}

#[derive(Deserialize)]
struct Claims {
    iss: String,
    sub: String,
    email: String,
    exp: u64,
    iat: u64,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    nbf: u64,
}

impl Access {
    async fn check(&self, h: &HeaderMap, lab: &Lab) -> Result<(), &'static str> {
        let mut values = h.get_all("cf-access-jwt-assertion").iter();
        let token = values
            .next()
            .ok_or("missing_assertion")?
            .to_str()
            .map_err(|_| "invalid_header")?;
        if values.next().is_some()
            || token.len() > 8192
            || token.split('.').count() != 3
            || !token.split('.').all(|part| {
                !part.is_empty()
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            })
        {
            return Err("invalid_header");
        }
        let head = decode_header(token).map_err(|_| "invalid_header")?;
        if head.alg != Algorithm::RS256
            || head.crit.is_some()
            || head.jku.is_some()
            || head.x5u.is_some()
            || head.jwk.is_some()
            || head.x5c.is_some()
            || head.typ.as_deref().is_some_and(|t| t != "JWT")
        {
            return Err("invalid_header");
        }
        let kid = head.kid.filter(|k| identifier(k)).ok_or("invalid_kid")?;
        let key = self.cache.lock().await.key(&self.issuer, &kid).await?;
        let mut policy = Validation::new(Algorithm::RS256);
        policy.set_required_spec_claims(&["iss", "aud", "exp", "sub"]);
        policy.set_audience(&[&self.audience]);
        policy.leeway = 0;
        let token = token.to_owned();
        let claims = tokio::task::spawn_blocking(move || decode::<Claims>(&token, &key, &policy))
            .await
            .map_err(|_| "verification_error")?
            .map_err(|e| match e.kind() {
                ErrorKind::InvalidSignature => "invalid_signature",
                ErrorKind::InvalidAudience => "invalid_audience",
                ErrorKind::ExpiredSignature => "expired",
                _ => "invalid_assertion",
            })?
            .claims;
        if claims.iss != self.issuer {
            return Err("invalid_issuer");
        }
        let now = jsonwebtoken::get_current_timestamp();
        if claims.exp <= now {
            return Err("expired");
        }
        if claims.iat > now + 30
            || claims.nbf > now + 30
            || claims.iat >= claims.exp
            || claims.nbf >= claims.exp
        {
            return Err("invalid_time");
        }
        if claims.kind != "app" || !identifier(&claims.sub) {
            return Err("invalid_identity");
        }
        if claims.email != self.email {
            return Err("denied_identity");
        }
        // A reissued address must not grant a replacement Access account the old tasks.
        let subject = hash(claims.sub.as_bytes());
        let pinned = self
            .subject
            .get_or_try_init(|| async {
                let first = subject.clone();
                lab.db(move |c, o| {
                    let existing: Option<String> = c.query_row(
                        "SELECT subject FROM access_binding WHERE owner=?",
                        [o],
                        |r| r.get(0),
                    )?;
                    if let Some(value) = existing {
                        return Ok(value);
                    }
                    c.execute(
                        "UPDATE access_binding SET subject=? WHERE owner=?",
                        params![first, o],
                    )?;
                    Ok(first)
                })
                .await
            })
            .await
            .map_err(|_| "binding_unavailable")?;
        if pinned != &subject {
            return Err("denied_identity");
        }
        Ok(())
    }
}

type Keys = HashMap<String, DecodingKey>;
#[derive(Default)]
struct Cache {
    keys: Keys,
    expires: u64,
    retry_after: u64,
    failed: bool,
}

fn seconds() -> u64 {
    #[cfg(test)]
    {
        (now() / 1000) as u64
    }
    #[cfg(not(test))]
    {
        static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        START
            .get_or_init(std::time::Instant::now)
            .elapsed()
            .as_secs()
    }
}
impl Cache {
    async fn key(&mut self, issuer: &str, kid: &str) -> Result<DecodingKey, &'static str> {
        let t = seconds();
        if t < self.expires
            && let Some(k) = self.keys.get(kid)
        {
            return Ok(k.clone());
        }
        if t >= self.retry_after {
            self.retry_after = t + 30;
            self.failed = true;
            if let Ok(Ok(keys)) = tokio::time::timeout(
                Duration::from_secs(if cfg!(test) { 2 } else { 5 }),
                fetch(issuer),
            )
            .await
            {
                self.keys = keys;
                self.expires = seconds() + 300;
                self.failed = false;
            }
        }
        if self.failed || seconds() >= self.expires {
            return Err("jwks_unavailable");
        }
        self.keys.get(kid).cloned().ok_or("unknown_kid")
    }
}

#[derive(Deserialize)]
struct Set {
    keys: Vec<Jwk>,
}
#[derive(Deserialize)]
struct Jwk {
    kid: String,
    kty: String,
    alg: String,
    r#use: String,
    n: String,
    e: String,
}
async fn fetch(issuer: &str) -> Result<Keys> {
    let builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none());
    #[cfg(not(test))]
    let (client, origin) = (builder.https_only(true).build()?, issuer.to_owned());
    #[cfg(test)]
    let (client, origin) = {
        ensure!(issuer == "https://synthetic.cloudflareaccess.com");
        let port = env::var("LAB_TEST_JWKS")?.parse::<u16>()?;
        (builder.build()?, format!("http://127.0.0.1:{port}"))
    };
    let mut res = client
        .get(format!("{origin}/cdn-cgi/access/certs"))
        .send()
        .await?;
    ensure!(res.status() == 200);
    let mut body = Vec::new();
    while let Some(chunk) = res.chunk().await? {
        ensure!(body.len() + chunk.len() <= 65536);
        body.extend(chunk);
    }
    let set: Set = serde_json::from_slice(&body)?;
    ensure!((1..=8).contains(&set.keys.len()));
    let mut keys = Keys::new();
    for k in set.keys {
        ensure!(
            identifier(&k.kid)
                && k.kty == "RSA"
                && k.alg == "RS256"
                && k.r#use == "sig"
                && k.e == "AQAB"
        );
        let n = BASE64_URL_SAFE_NO_PAD.decode(&k.n)?;
        ensure!((256..=512).contains(&n.len()) && n[0] >= 128 && n[n.len() - 1] % 2 == 1);
        let key = DecodingKey::from_rsa_components(&k.n, &k.e)?;
        ensure!(keys.insert(k.kid, key).is_none());
    }
    Ok(keys)
}
