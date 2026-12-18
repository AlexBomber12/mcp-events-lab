use super::*;
#[test]
fn boundaries() {
    assert_eq!(iso(1234), "1970-01-01T00:00:01.234Z");
    for url in [
        "http://example.org",
        "https://127.0.0.1",
        "https://x:444",
        "https://x@y",
        "https://x/#a",
        "https://[::1]",
    ] {
        assert!(hook::destination(url).is_err());
    }
    for ip in [
        "127.0.0.1",
        "169.254.169.254",
        "10.1.1.1",
        "100.64.1.1",
        "192.0.2.1",
        "::1",
        "fc00::1",
        "::ffff:127.0.0.1",
    ] {
        assert!(!hook::public(ip.parse().unwrap()));
    }
    assert!(hook::public("8.8.8.8".parse().unwrap()));
    for code in [410, 413, 302, 400, 401] {
        assert!(!retry(code));
    }
    for code in [0, 408, 429, 500, 503] {
        assert!(retry(code));
    }
    for len in [23, 24, 64, 65] {
        assert_eq!(
            hook::secret(&format!("whsec_{}", BASE64_STANDARD.encode(vec![1; len]))).is_ok(),
            (24..=64).contains(&len)
        );
    }
    assert!(!identifier("bad\n"));
    assert!(!identifier(&"x".repeat(81)));
}
#[tokio::test]
async fn isolated_server() {
    if std::env::var_os("LAB_TEST_RECEIVER").is_some() {
        run().await.unwrap();
    }
}

#[test]
fn dry_run() -> Result<()> {
    let mut db = Connection::open_in_memory()?;
    db.execute_batch(include_str!("schema.sql"))?;
    let tx = db.transaction()?;
    let args = json!({"scenario":"lab","requested_field":"code","idempotency_key":"one"});
    let task = tool(&tx, "user", "create_test_task", args.clone())?;
    assert_eq!(task, tool(&tx, "user", "create_test_task", args)?);
    assert!(
        tool(
            &tx,
            "other",
            "get_test_task",
            json!({"task_id":task["task_id"]})
        )
        .is_err()
    );
    tx.execute("UPDATE tasks SET due=0", [])?;
    for (sid, scenario) in [("yes", "lab"), ("no", "different")] {
        tx.execute("INSERT INTO subs(id,owner,name,scenario,expires,generation) VALUES(?,'user',?,?,?,'v')",params![sid,ASK,scenario,now()+60000])?;
    }
    schedule(&tx, "user")?;
    schedule(&tx, "user")?;
    let (event, body): (String, String) = tx.query_row("SELECT id,body FROM events", [], |r| {
        Ok((r.get(0)?, r.get(1)?))
    })?;
    assert_eq!(
        serde_json::from_str::<V>(&body)?["data"]["task_id"],
        task["task_id"]
    );
    assert_eq!(
        tx.query_row("SELECT group_concat(sub) FROM deliveries", [], |r| r
            .get::<_, String>(0))?,
        "yes"
    );
    let key = format!("whsec_{}", BASE64_STANDARD.encode(random::<32>()));
    assert!(hook::signature(&key, &event, 1, &body)?.starts_with("v1,"));
    tx.rollback()?;
    for table in ["tasks", "subs", "events", "deliveries", "attempts"] {
        assert_eq!(
            db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r
                .get::<_, i64>(0))?,
            0
        );
    }
    Ok(())
}
