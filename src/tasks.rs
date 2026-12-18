use super::*;
pub const ASK: &str = "task.information_required";
pub const DONE: &str = "task.completed";
fn ident() -> V {
    json!({"type":"string","minLength":1,"maxLength":80,"pattern":"^[A-Za-z0-9_.-]+$"})
}
fn schema(properties: V, required: &[&str]) -> V {
    json!({"type":"object","properties":properties,"required":required,"additionalProperties":false})
}
pub fn catalog() -> V {
    let make = |name: &str, description: &str, input: V, read: bool| json!({"name":name,"description":description,"inputSchema":input,"annotations":{"readOnlyHint":read,"destructiveHint":false,"idempotentHint":true,"openWorldHint":!read}});
    json!([
        make(
            "create_test_task",
            "Persist one delayed synthetic request. Subscribe before creation. Reuse key only with identical inputs.",
            schema(
                json!({"idempotency_key":ident(),"scenario":ident(),"delay_seconds":{"type":"integer","minimum":2,"maximum":3600,"default":300},"requested_field":ident(),"description":{"type":"string","maxLength":200,"pattern":"^[ -~]*$"}}),
                &["scenario", "requested_field", "idempotency_key"]
            ),
            false
        ),
        make(
            "get_test_task",
            "Read your task, synthetic result and delivery counts.",
            schema(json!({"task_id":ident()}), &["task_id"]),
            true
        ),
        make(
            "provide_information",
            "Persist a synthetic answer once and enqueue completion. Use the outstanding request ID.",
            schema(
                json!({"task_id":ident(),"request_id":ident(),"value":ident(),"idempotency_key":ident()}),
                &["task_id", "request_id", "value", "idempotency_key"]
            ),
            false
        )
    ])
}
pub fn events() -> V {
    V::Array([ASK,DONE].iter().map(|name|json!({"name":name,"description":if *name==ASK{"Delayed synthetic task needs the requested field."}else{"Synthetic answer saved. No further answer needed."},"delivery":["webhook"],"inputSchema":schema(json!({"scenario":ident()}),&["scenario"]),"payloadSchema":schema(json!({"scenario":ident(),"task_id":ident(),"request_id":ident(),"requested_field":ident()}),&["scenario","task_id","request_id","requested_field"])})).collect())
}
pub fn tool(c: &Connection, o: &str, name: &str, mut a: V) -> Result<V> {
    let t = now();
    let task = match name {
        "create_test_task" => {
            keys(
                &a,
                &[
                    "scenario",
                    "requested_field",
                    "delay_seconds",
                    "description",
                    "idempotency_key",
                ],
            )?;
            if a.get("delay_seconds").is_none() {
                a["delay_seconds"] = json!(300)
            }
            let delay = a["delay_seconds"]
                .as_i64()
                .filter(|n| (2..=3600).contains(n))
                .context("delay")?;
            if let Some(d) = a.get("description") {
                ensure!(
                    d.as_str().is_some_and(
                        |s| s.len() <= 200 && s.bytes().all(|b| (32..127).contains(&b))
                    )
                )
            }
            let scenario = field(&a, "scenario")?;
            let requested = field(&a, "requested_field")?;
            let k = field(&a, "idempotency_key")?;
            let args = json!([scenario, requested, delay, a["description"]]).to_string();
            let due = t + delay * 1000;
            c.execute("INSERT INTO tasks(id,owner,idem,args,scenario,field,created,due,deadline,state) VALUES(?,?,?,?,?,?,?,?,?,'scheduled') ON CONFLICT(owner,idem) DO NOTHING",params![id(),o,k,args,scenario,requested,t,due,due+86400000])?;
            c.query_row(
                "SELECT id FROM tasks WHERE owner=? AND idem=? AND args=?",
                params![o, k, args],
                |r| r.get::<_, String>(0),
            )?
        }
        "get_test_task" => {
            keys(&a, &["task_id"])?;
            field(&a, "task_id")?.to_owned()
        }
        "provide_information" => {
            keys(&a, &["task_id", "request_id", "value", "idempotency_key"])?;
            let task = field(&a, "task_id")?;
            let req = field(&a, "request_id")?;
            let value = field(&a, "value")?;
            let k = field(&a, "idempotency_key")?;
            let changed = c.execute(
                "UPDATE tasks SET result=?,answer_key=?,finished=?,state='completed'
  WHERE owner=? AND id=? AND request=? AND state='waiting_for_information' AND deadline>?",
                params![value, k, t, o, task, req, t],
            )?;
            if changed == 1 {
                enqueue(c, o, task, DONE, t)?;
                info!(task_id = task, request_id = req, "information staged");
            } else {
                c.query_row("SELECT 1 FROM tasks WHERE owner=? AND id=? AND request=? AND state='completed' AND result=? AND answer_key=?",params![o,task,req,value,k],|_|Ok(()))?;
            }
            task.to_owned()
        }
        _ => anyhow::bail!("unknown tool"),
    };
    let mut summary = json!({});
    let mut q=c.prepare("SELECT d.state,count(*) FROM deliveries d JOIN events e ON d.event=e.id WHERE e.task=? GROUP BY d.state")?;
    let mut rows = q.query([&task])?;
    while let Some(r) = rows.next()? {
        summary[r.get::<_, String>(0)?] = json!(r.get::<_, i64>(1)?)
    }
    Ok(c.query_row(
        "SELECT state,created,due,request,field,finished,result FROM tasks WHERE owner=? AND id=?",
        params![o, task],
        |r| {
            Ok(json!({
                "task_id":task, "state":r.get::<_,String>(0)?,
                "created_at":iso(r.get(1)?), "scheduled_at":iso(r.get(2)?),
                "request_id":r.get::<_,Option<String>>(3)?, "requested_field":r.get::<_,String>(4)?,
                "completed_at":r.get::<_,Option<i64>>(5)?.map(iso),
                "result":r.get::<_,Option<String>>(6)?, "deliveries":summary
            }))
        },
    )?)
}
fn enqueue(c: &Connection, o: &str, task: &str, name: &str, t: i64) -> Result<()> {
    let event = id();
    let (scenario, req, f): (String, String, String) = c.query_row(
        "SELECT scenario,request,field FROM tasks WHERE id=? AND owner=?",
        params![task, o],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let body=json!({"name":name,"eventId":event,"timestamp":iso(t),"cursor":null,"data":{"scenario":scenario,"task_id":task,"request_id":req,"requested_field":f}}).to_string();
    ensure!(body.len() <= 262144);
    c.execute(
        "INSERT INTO events VALUES(?,?,?,?)",
        params![event, task, name, body],
    )?;
    c.execute("INSERT INTO deliveries SELECT ?,id,generation,'queued',?,0 FROM subs WHERE owner=? AND name=? AND scenario=? AND expires>?",params![event,t,o,name,scenario,t])?;
    info!(
        event_id = event,
        task_id = task,
        request_id = req,
        name,
        "event staged"
    );
    Ok(())
}
pub fn schedule(c: &Connection, o: &str) -> Result<()> {
    let t = now();
    c.execute("UPDATE tasks SET state=CASE state WHEN 'scheduled' THEN 'failed' ELSE 'expired' END WHERE owner=? AND deadline<=? AND state IN ('scheduled','waiting_for_information')",params![o,t])?;
    let mut q = c.prepare(
        "SELECT id FROM tasks WHERE owner=? AND state='scheduled' AND due<=? ORDER BY due LIMIT 32",
    )?;
    let pending = q
        .query_map(params![o, t], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for task in pending {
        c.execute(
            "UPDATE tasks SET state='waiting_for_information',request=? WHERE id=?",
            params![id(), task],
        )?;
        enqueue(c, o, &task, ASK, t)?;
    }
    c.execute("UPDATE deliveries SET state='cancelled' WHERE state='queued' AND NOT EXISTS(SELECT 1 FROM subs WHERE subs.id=deliveries.sub AND subs.generation=deliveries.generation AND owner=? AND expires>?)",params![o,t])?;
    Ok(())
}
pub fn retry(status: u16) -> bool {
    matches!(status, 0 | 408 | 429 | 500..=599)
}
