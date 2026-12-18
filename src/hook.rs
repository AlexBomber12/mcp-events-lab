use super::*;
use reqwest::{Client, Url};
use ring::{aead::*, hmac};
use std::net::IpAddr;
#[derive(Debug)]
pub struct Callback(pub &'static str);
impl std::fmt::Display for Callback {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for Callback {}
pub fn destination(s: &str) -> Result<Url> {
    ensure!(s.len() <= 2048 && s.starts_with("https://") && !s.contains(['\\', '\r', '\n', '\t']));
    let u = Url::parse(s)?;
    ensure!(
        u.domain().is_some()
            && u.port().is_none()
            && u.fragment().is_none()
            && u.username().is_empty()
            && u.password().is_none()
    );
    Ok(u)
}
pub fn public(ip: IpAddr) -> bool {
    let IpAddr::V4(a) = ip else { return false };
    !matches!(
        a.octets(),
        [0 | 10 | 127 | 224..=255, ..]
            | [100, 64..=127, ..]
            | [169, 254, ..]
            | [172, 16..=31, ..]
            | [192, 0, 0 | 2, _]
            | [192, 88, 99, _]
            | [192, 168, ..]
            | [198, 18 | 19, ..]
            | [198, 51, 100, _]
            | [203, 0, 113, _]
            | [168, 63, 129, 16]
    )
}
pub fn secret(s: &str) -> Result<Vec<u8>> {
    let k = BASE64_STANDARD.decode(s.strip_prefix("whsec_").context("prefix")?)?;
    ensure!((24..=64).contains(&k.len()));
    Ok(k)
}
pub(super) fn signature(s: &str, mid: &str, stamp: i64, body: &str) -> Result<String> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, &secret(s)?);
    Ok(format!(
        "v1,{}",
        BASE64_STANDARD.encode(hmac::sign(&key, format!("{mid}.{stamp}.{body}").as_bytes()))
    ))
}
async fn route(u: Url) -> Result<(Client, Url)> {
    let builder = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(8));
    #[cfg(test)]
    {
        ensure!(u.domain() == Some("receiver.invalid"));
        let port = env::var("LAB_TEST_RECEIVER")?.parse::<u16>()?;
        Ok((
            builder.build()?,
            Url::parse(&format!("http://127.0.0.1:{port}{}", u.path()))?,
        ))
    }
    #[cfg(not(test))]
    {
        let host = u.domain().context("host")?;
        let mut addresses = tokio::net::lookup_host((host, 443))
            .await?
            .filter(|a| a.is_ipv4())
            .collect::<Vec<_>>();
        ensure!(addresses.iter().all(|a| public(a.ip())));
        let addr = addresses.pop().context("no IPv4")?;
        Ok((builder.https_only(true).resolve(host, addr).build()?, u))
    }
}
async fn send(
    config: &V,
    sub: &str,
    mid: &str,
    body: &str,
    challenge: Option<&str>,
) -> Result<u16> {
    let work = async {
        let (client, url) = route(destination(config["url"].as_str().context("url")?)?).await?;
        let stamp = jiff::Timestamp::now().as_second();
        let mut sig = signature(
            config["secret"].as_str().context("secret")?,
            mid,
            stamp,
            body,
        )?;
        if config["until"].as_i64().unwrap_or_default() > now() {
            sig.push(' ');
            sig.push_str(&signature(
                config["old"].as_str().context("old")?,
                mid,
                stamp,
                body,
            )?);
        }
        let mut res = client
            .post(url)
            .header("Content-Type", "application/json")
            .header("webhook-id", mid)
            .header("webhook-timestamp", stamp)
            .header("webhook-signature", sig)
            .header("X-MCP-Subscription-Id", sub)
            .body(body.to_owned())
            .send()
            .await?;
        let status = res.status();
        if let Some(expected) = challenge {
            ensure!(status.is_success());
            let mut bytes = Vec::new();
            while let Some(chunk) = res.chunk().await? {
                ensure!(bytes.len() + chunk.len() <= 4096);
                bytes.extend(chunk)
            }
            let v: V = serde_json::from_slice(&bytes)?;
            ensure!(bool::from(
                expected
                    .as_bytes()
                    .ct_eq(v["challenge"].as_str().unwrap_or_default().as_bytes())
            ));
        }
        Ok::<_, anyhow::Error>(status.as_u16())
    };
    tokio::time::timeout(Duration::from_secs(if cfg!(test) { 2 } else { 7 }), work)
        .await
        .map_err(|_| Callback("timeout"))?
        .map_err(|_| Callback("challenge_failed").into())
}
impl Lab {
    fn cipher(&self) -> LessSafeKey {
        LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &self.key).unwrap())
    }
    fn seal(&self, s: &str, v: &V) -> Result<Vec<u8>> {
        let n = random::<12>();
        let mut b = serde_json::to_vec(v)?;
        self.cipher()
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(n),
                Aad::from(s.as_bytes()),
                &mut b,
            )
            .map_err(|_| invalid())?;
        b.extend(n);
        Ok(b)
    }
    pub fn open(&self, s: &str, mut b: Vec<u8>) -> Result<V> {
        ensure!(b.len() >= 28);
        let n = b.split_off(b.len() - 12);
        let plain = self
            .cipher()
            .open_in_place(
                Nonce::assume_unique_for_key(n.try_into().unwrap()),
                Aad::from(s.as_bytes()),
                &mut b,
            )
            .map_err(|_| invalid())?;
        Ok(serde_json::from_slice(plain)?)
    }
    pub async fn subscription(&self, p: V, add: bool) -> Result<V> {
        let name = field(&p, "name")?.to_owned();
        ensure!(matches!(name.as_str(), ASK | DONE) && p["cursor"].is_null());
        keys(&p["arguments"], &["scenario"])?;
        let scenario = field(&p["arguments"], "scenario")?.to_owned();
        let d = &p["delivery"];
        ensure!(d["mode"] == "webhook");
        let url = d["url"].as_str().context("url")?;
        destination(url).map_err(|_| Callback("invalid_url"))?;
        let target = hash(json!([*self.owner, url]).to_string().as_bytes());
        let sub = hash(
            json!([target,name,{"scenario":scenario}])
                .to_string()
                .as_bytes(),
        );
        let sid = sub.clone();
        if !add {
            self.db(move |c, o| {
                c.execute("DELETE FROM subs WHERE id=? AND owner=?", params![sid, o])?;
                Ok(())
            })
            .await?;
            info!(subscription_id = sub, "unsubscribed");
            return Ok(json!({}));
        }
        let key = d["secret"].as_str().context("key")?;
        secret(key)?;
        let ttl = match p.get("ttlMs") {
            None | Some(V::Null) => 86400000,
            Some(x) => x.as_i64().filter(|x| *x > 0).context("ttl")?.min(86400000),
        };
        let dest = target.clone();
        let cached = self
            .db(move |c, o| {
                Ok(c.query_row(
                    "SELECT max(verified) FROM subs WHERE owner=? AND target=? AND expires>?",
                    params![o, dest, now()],
                    |r| r.get::<_, Option<i64>>(0),
                )?)
            })
            .await?;
        let mut config = json!({"url":url,"secret":key});
        let verified = if let Some(t) = cached.filter(|t| (0..60000).contains(&(now() - t))) {
            t
        } else {
            let challenge = BASE64_URL_SAFE_NO_PAD.encode(random::<32>());
            let body = json!({"type":"verification","challenge":challenge}).to_string();
            send(&config, &sub, &id(), &body, Some(&challenge)).await?;
            info!(subscription_id = sub, "callback verified");
            now()
        };
        let lab = self.clone();
        let key = key.to_owned();
        let expires = self
            .db(move |c, o| {
                let t = now();
                let expires = t + ttl;
                // Do not resurrect deliveries if the previous grant expired during verification.
                let prior = c
                    .query_row(
                        "SELECT box,generation FROM subs WHERE owner=? AND id=? AND expires>?",
                        params![o, sid, t],
                        |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, String>(1)?)),
                    )
                    .optional()?;
                let mut generation = id();
                if let Some((b, g)) = prior {
                    generation = g;
                    let old = lab.open(&sid, b)?;
                    if old["secret"] != key {
                        config["old"] = old["secret"].clone();
                        config["until"] = json!(t + 60000);
                    } else if old["until"].as_i64().is_some_and(|end| end > t) {
                        config = old;
                    }
                }
                let b = lab.seal(&sid, &config)?;
                c.execute(
                    "INSERT OR REPLACE INTO subs VALUES(?,?,?,?,?,?,?,?,?)",
                    params![
                        sid, o, name, scenario, target, verified, expires, b, generation
                    ],
                )?;
                Ok(expires)
            })
            .await?;
        info!(subscription_id = sub, expires, "subscription saved");
        Ok(json!({"id":sub,"cursor":null,"truncated":false,"refreshBefore":iso(expires)}))
    }
    pub async fn deliver(&self) -> Result<()> {
        #[cfg(test)]
        if std::path::Path::new("pause").exists() {
            return Ok(());
        }
        let job = self.db(|c,o| {
            let t=now();
            let job=c.query_row(
                "SELECT event,sub,n+1,body,box FROM deliveries d
                 JOIN events e ON d.event=e.id
                 JOIN subs s ON s.id=d.sub AND d.generation=s.generation
                 WHERE d.state='queued' AND d.next<=? AND s.expires>? AND s.owner=?
                 ORDER BY d.next,d.rowid LIMIT 1",
                params![t,t,o],
                |r| Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,i64>(2)?,
                        r.get::<_,String>(3)?,r.get::<_,Vec<u8>>(4)?))
            ).optional()?;
            if let Some((event,sub,n,_,_))=&job {
                // Commit an ambiguous attempt and lease before leaving SQLite.
                c.execute("INSERT INTO attempts VALUES(?,?,?,?,NULL,'unknown')",
                          params![event,sub,n,t])?;
                c.execute(
                    "UPDATE deliveries SET next=?,n=?,state=CASE WHEN ?>=6 THEN 'unknown' ELSE 'queued' END
                     WHERE event=? AND sub=?",
                    params![t+10000,n,n,event,sub])?;
            }
            Ok(job)
        }).await?;
        let Some((event, sub, n, body, b)) = job else {
            return Ok(());
        };
        info!(event_id = event, subscription_id = sub, n, "sending");
        let config = self.open(&sub, b)?;
        let result = send(&config, &sub, &event, &body, None).await;
        let status = result.as_ref().copied().unwrap_or(0);
        let outcome = match status {
            200..=299 => "accepted",
            0 if result
                .err()
                .and_then(|e| e.downcast::<Callback>().ok())
                .is_some_and(|e| e.0 == "timeout") =>
            {
                "timeout"
            }
            0 => "network",
            _ => "http_error",
        };
        let state = if outcome == "accepted" {
            "accepted"
        } else if retry(status) && n < 6 {
            "queued"
        } else {
            "failed"
        };
        let next = now() + (1000 << n) + i64::from(random::<1>()[0]) * 3;
        #[cfg(test)]
        if std::path::Path::new("crash").exists() {
            std::process::exit(73)
        }
        loop {
            let (e, s) = (event.clone(), sub.clone());
            let saved = self
                .db(move |c, _| {
                    c.execute(
                "UPDATE attempts SET status=NULLIF(?,0),outcome=? WHERE event=? AND sub=? AND n=?",
                params![status, outcome, e, s, n],
            )?;
                    c.execute(
                        "UPDATE deliveries SET state=?,next=? WHERE event=? AND sub=? AND n=?",
                        params![state, next, e, s, n],
                    )?;
                    Ok(())
                })
                .await;
            if let Err(err) = saved {
                if matches!(
                    err.downcast_ref::<rusqlite::Error>()
                        .and_then(|e| e.sqlite_error_code()),
                    Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
                ) {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
                return Err(err);
            }
            break;
        }
        info!(
            event_id = event,
            subscription_id = sub,
            status,
            state,
            outcome,
            next,
            "delivery result"
        );
        Ok(())
    }
}
