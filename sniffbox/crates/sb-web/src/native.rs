// Copyright (c) 2026, https://blog.03k.org. All rights reserved.

use crate::http::ReqHead;
use crate::server::ServerConfig;
use crate::{respond, screen, sse};
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::broadcast::error::RecvError;

const JSON: (&str, &str) = ("Content-Type", "application/json");

pub async fn handle(
    stream: &mut TcpStream,
    req: &ReqHead,
    cfg: &ServerConfig,
    ka: bool,
    body: &[u8],
    shutdown: &tokio::sync::watch::Receiver<bool>,
) -> io::Result<bool> {
    match req.path_only() {
        "/sniffbox/probe" => {
            probe(stream, req, cfg, ka, body).await?;
            Ok(ka)
        }
        "/sniffbox/ruletest" => {
            rule_test(stream, req, cfg, ka, body).await?;
            Ok(ka)
        }
        "/sniffbox/logs/sse" => {
            logs_sse(stream, req, cfg, shutdown).await?;
            Ok(false)
        }
        "/sniffbox/screen" => {
            screen_snapshot(stream, cfg, ka).await?;
            Ok(ka)
        }
        "/sniffbox/screen/sse" => {
            screen_sse(stream, cfg, shutdown).await?;
            Ok(false)
        }
        "/sniffbox/traffic/total" => {
            traffic_total(stream, cfg, ka).await?;
            Ok(ka)
        }
        "/sniffbox/traffic/clear" => {
            if post_only(stream, req, ka).await? {
                traffic_clear(stream, cfg, ka).await?;
            }
            Ok(ka)
        }
        "/sniffbox/traffic/view" | "/sniffbox/traffic/view/sse" => {
            traffic_view(stream, req, cfg, ka, shutdown).await
        }
        "/sniffbox/nodes" => {
            nodes_get(stream, cfg, ka).await?;
            Ok(ka)
        }
        "/sniffbox/proxies" => {
            proxies_get(stream, req, cfg, ka).await?;
            Ok(ka)
        }
        "/sniffbox/proxy" => {
            proxy_detail_get(stream, req, cfg, ka).await?;
            Ok(ka)
        }
        "/sniffbox/smart/fixed" => {
            smart_fixed_set(stream, req, cfg, ka, body).await?;
            Ok(ka)
        }
        "/sniffbox/nodes/clear" => {
            if post_only(stream, req, ka).await? {
                nodes_clear(stream, cfg, ka).await?;
            }
            Ok(ka)
        }
        "/sniffbox/info" => {
            info_get(stream, cfg, crate::info::InfoScope::All, ka).await?;
            Ok(ka)
        }
        "/sniffbox/info/static" => {
            info_get(stream, cfg, crate::info::InfoScope::Static, ka).await?;
            Ok(ka)
        }
        "/sniffbox/info/dynamic" => {
            info_get(stream, cfg, crate::info::InfoScope::Dynamic, ka).await?;
            Ok(ka)
        }
        "/sniffbox/geo" => {
            geo_status(stream, cfg, ka).await?;
            Ok(ka)
        }
        "/sniffbox/reload" => {
            if post_only(stream, req, ka).await? {
                reload(stream, cfg, ka).await?;
            }
            Ok(ka)
        }
        "/sniffbox/clash/up" => {
            if post_only(stream, req, ka).await? {
                clash_up(stream, cfg, ka).await?;
            }
            Ok(ka)
        }
        "/sniffbox/cloudflared" => {
            cloudflared_status(stream, cfg, ka).await?;
            Ok(ka)
        }
        "/sniffbox/cloudflared/restart" => {
            cloudflared_restart(stream, req, cfg, ka).await?;
            Ok(ka)
        }
        "/sniffbox/cloudflared/logs" => {
            cloudflared_logs(stream, cfg, ka).await?;
            Ok(ka)
        }
        "/sniffbox/cloudflared/logs/sse" => {
            cloudflared_logs_sse(stream, cfg, shutdown).await?;
            Ok(false)
        }
        _ => {
            respond::not_found(stream, ka).await?;
            Ok(ka)
        }
    }
}

async fn post_only(stream: &mut TcpStream, req: &ReqHead, ka: bool) -> io::Result<bool> {
    if req.method.eq_ignore_ascii_case("POST") {
        return Ok(true);
    }
    respond::send(
        stream,
        405,
        "Method Not Allowed",
        &[JSON, ("Allow", "POST")],
        br#"{"message":"use POST"}"#,
        ka,
    )
    .await?;
    Ok(false)
}

async fn probe(
    stream: &mut TcpStream,
    req: &ReqHead,
    cfg: &ServerConfig,
    ka: bool,
    body: &[u8],
) -> io::Result<()> {
    let Some(src) = cfg.probe.as_ref() else {
        return respond::not_found(stream, ka).await;
    };
    if !req.method.eq_ignore_ascii_case("POST") {
        return respond::send(
            stream,
            405,
            "Method Not Allowed",
            &[JSON, ("Allow", "POST")],
            b"",
            ka,
        )
        .await;
    }
    let Ok(body) = std::str::from_utf8(body) else {
        let msg = br#"{"ok":false,"denied":true,"error":"body must be utf-8"}"#;
        return respond::send(stream, 400, "Bad Request", &[JSON], msg, ka).await;
    };
    match src.probe(body).await {
        Ok(out) => respond::send(stream, 200, "OK", &[JSON], out.as_bytes(), ka).await,

        Err(_busy) => {
            let msg = br#"{"ok":false,"busy":true,"error":"too many concurrent probes"}"#;
            respond::send(
                stream,
                429,
                "Too Many Requests",
                &[JSON, ("Retry-After", "1")],
                msg,
                ka,
            )
            .await
        }
    }
}

async fn rule_test(
    stream: &mut TcpStream,
    req: &ReqHead,
    cfg: &ServerConfig,
    ka: bool,
    body: &[u8],
) -> io::Result<()> {
    let Some(src) = cfg.probe.as_ref() else {
        return respond::not_found(stream, ka).await;
    };
    if !req.method.eq_ignore_ascii_case("POST") {
        return respond::send(
            stream,
            405,
            "Method Not Allowed",
            &[JSON, ("Allow", "POST")],
            b"",
            ka,
        )
        .await;
    }

    if !cfg.clash_enabled {
        let msg = br#"{"ok":false,"error":"rule test requires clash (yaml/suburl mode)"}"#;
        return respond::send(stream, 503, "Service Unavailable", &[JSON], msg, ka).await;
    }
    match crate::rule_test::run(cfg, Arc::clone(src), body).await {
        Ok(out) => respond::send(stream, 200, "OK", &[JSON], out.as_bytes(), ka).await,
        Err(_busy) => {
            let msg = br#"{"ok":false,"busy":true,"error":"too many concurrent probes"}"#;
            respond::send(
                stream,
                429,
                "Too Many Requests",
                &[JSON, ("Retry-After", "1")],
                msg,
                ka,
            )
            .await
        }
    }
}

async fn geo_status(stream: &mut TcpStream, cfg: &ServerConfig, ka: bool) -> io::Result<()> {
    let Some(src) = cfg.geo.as_ref() else {
        return respond::not_found(stream, ka).await;
    };
    let body = src.status_json();
    respond::send(stream, 200, "OK", &[JSON], body.as_bytes(), ka).await
}

async fn traffic_total(stream: &mut TcpStream, cfg: &ServerConfig, ka: bool) -> io::Result<()> {
    let Some(src) = cfg.traffic.as_ref() else {
        return respond::not_found(stream, ka).await;
    };
    let (d, u) = src.totals();
    let body = format!(r#"{{"downloadTotal":{d},"uploadTotal":{u}}}"#);
    respond::send(
        stream,
        200,
        "OK",
        &[("Content-Type", "application/json")],
        body.as_bytes(),
        ka,
    )
    .await
}

async fn nodes_get(stream: &mut TcpStream, cfg: &ServerConfig, ka: bool) -> io::Result<()> {
    let Some(src) = cfg.nodes.as_ref() else {
        return respond::not_found(stream, ka).await;
    };
    let body = src.nodes_json();
    respond::send(
        stream,
        200,
        "OK",
        &[("Content-Type", "application/json")],
        body.as_bytes(),
        ka,
    )
    .await
}

async fn proxies_get(
    stream: &mut TcpStream,
    req: &ReqHead,
    cfg: &ServerConfig,
    ka: bool,
) -> io::Result<()> {
    let Some(src) = cfg.proxies.as_ref() else {
        return respond::not_found(stream, ka).await;
    };

    let fresh = req.path.contains("fresh=1");
    let src = Arc::clone(src);
    let body = tokio::task::spawn_blocking(move || {
        if fresh {
            src.proxies_json_fresh()
        } else {
            src.proxies_json()
        }
    })
    .await
    .unwrap_or_else(|_| "{}".to_string());

    let etag = etag_of(body.as_bytes());
    if req
        .header("if-none-match")
        .is_some_and(|v| if_none_match_hits(v, &etag))
    {
        return respond::not_modified(stream, &etag, ka).await;
    }
    respond::send(
        stream,
        200,
        "OK",
        &[JSON, ("ETag", &etag), ("Cache-Control", "no-cache")],
        body.as_bytes(),
        ka,
    )
    .await
}

fn etag_of(body: &[u8]) -> String {
    use std::hash::{DefaultHasher, Hasher};
    let mut h = DefaultHasher::new();
    h.write(body);
    format!("\"{:016x}\"", h.finish())
}

fn if_none_match_hits(header: &[u8], etag: &str) -> bool {
    let Ok(header) = std::str::from_utf8(header) else {
        return false;
    };
    let strip_weak = |t: &str| t.strip_prefix("W/").unwrap_or(t).to_string();
    let current = strip_weak(etag);
    header
        .split(',')
        .map(str::trim)
        .any(|t| t == "*" || strip_weak(t) == current)
}

async fn proxy_detail_get(
    stream: &mut TcpStream,
    req: &ReqHead,
    cfg: &ServerConfig,
    ka: bool,
) -> io::Result<()> {
    let Some(src) = cfg.proxies.as_ref() else {
        return respond::not_found(stream, ka).await;
    };
    let Some(name) = query_param(&req.path, "name").filter(|n| !n.is_empty()) else {
        return respond::send(
            stream,
            400,
            "Bad Request",
            &[JSON],
            br#"{"message":"missing name"}"#,
            ka,
        )
        .await;
    };
    let src = Arc::clone(src);
    let (status, body) = tokio::task::spawn_blocking(move || src.proxy_detail(&name))
        .await
        .unwrap_or((500, r#"{"message":"internal"}"#.to_string()));
    let reason = if status == 200 { "OK" } else { "Not Found" };
    respond::send(stream, status, reason, &[JSON], body.as_bytes(), ka).await
}

async fn smart_fixed_set(
    stream: &mut TcpStream,
    req: &ReqHead,
    cfg: &ServerConfig,
    ka: bool,
    body: &[u8],
) -> io::Result<()> {
    let Some(src) = cfg.proxies.as_ref() else {
        return respond::not_found(stream, ka).await;
    };
    if !req.method.eq_ignore_ascii_case("POST") {
        return respond::send(
            stream,
            405,
            "Method Not Allowed",
            &[JSON, ("Allow", "POST")],
            b"",
            ka,
        )
        .await;
    }
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(body) else {
        let msg = br#"{"message":"bad request"}"#;
        return respond::send(stream, 400, "Bad Request", &[JSON], msg, ka).await;
    };
    let group = v.get("group").and_then(|g| g.as_str()).unwrap_or_default();
    if group.is_empty() {
        let msg = br#"{"message":"missing group"}"#;
        return respond::send(stream, 400, "Bad Request", &[JSON], msg, ka).await;
    }

    let node = v
        .get("node")
        .and_then(|n| n.as_str())
        .filter(|n| !n.is_empty())
        .map(str::to_string);
    let group = group.to_string();
    let src = Arc::clone(src);
    let (status, out) = tokio::task::spawn_blocking(move || src.smart_fix(&group, node.as_deref()))
        .await
        .unwrap_or((500, r#"{"message":"internal"}"#.to_string()));
    let reason = match status {
        200 => "OK",
        404 => "Not Found",
        409 => "Conflict",
        503 => "Service Unavailable",
        _ => "Error",
    };
    respond::send(stream, status, reason, &[JSON], out.as_bytes(), ka).await
}

fn query_param(path: &str, key: &str) -> Option<String> {
    let q = path.split_once('?').map(|(_, q)| q)?;
    q.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        (k == key).then(|| pct_decode(v))
    })
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < b.len() => {
                let hi = (b[i + 1] as char).to_digit(16);
                let lo = (b[i + 2] as char).to_digit(16);
                if let (Some(h), Some(l)) = (hi, lo) {
                    out.push((h * 16 + l) as u8);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn nodes_clear(stream: &mut TcpStream, cfg: &ServerConfig, ka: bool) -> io::Result<()> {
    let Some(src) = cfg.nodes.as_ref() else {
        return respond::not_found(stream, ka).await;
    };
    src.clear();
    respond::send(
        stream,
        200,
        "OK",
        &[("Content-Type", "application/json")],
        br#"{"cleared":true}"#,
        ka,
    )
    .await
}

async fn info_get(
    stream: &mut TcpStream,
    cfg: &ServerConfig,
    scope: crate::info::InfoScope,
    ka: bool,
) -> io::Result<()> {
    let Some(src) = cfg.info.as_ref() else {
        return respond::not_found(stream, ka).await;
    };

    if scope != crate::info::InfoScope::Dynamic
        && let Some(p) = cfg.proxies.as_ref()
    {
        p.warm();
    }

    let src = src.clone();
    let body = tokio::task::spawn_blocking(move || src.info_json(scope))
        .await
        .unwrap_or_else(|_| "{}".to_string());
    respond::send(
        stream,
        200,
        "OK",
        &[("Content-Type", "application/json")],
        body.as_bytes(),
        ka,
    )
    .await
}

async fn reload(stream: &mut TcpStream, cfg: &ServerConfig, ka: bool) -> io::Result<()> {
    let Some(argv) = cfg.reload_cmd.as_ref().filter(|a| !a.is_empty()) else {

        return respond::send(
            stream,
            501,
            "Not Implemented",
            &[("Content-Type", "application/json")],
            br#"{"reloading":false,"error":"disabled"}"#,
            ka,
        )
        .await;
    };
    use std::sync::atomic::Ordering;

    if cfg
        .reload_inflight
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return respond::send(
            stream,
            409,
            "Conflict",
            &[("Content-Type", "application/json")],
            br#"{"reloading":true,"already":true}"#,
            ka,
        )
        .await;
    }
    let mut cmd = tokio::process::Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let spawned = cmd.spawn();
    match spawned {
        Ok(mut child) => {
            tracing::info!(cmd = %argv.join(" "), "gateway reload triggered");

            let flag = cfg.reload_inflight.clone();
            tokio::spawn(async move {
                let _ = child.wait().await;
                flag.store(false, Ordering::Release);
            });
            respond::send(
                stream,
                200,
                "OK",
                &[("Content-Type", "application/json")],
                br#"{"reloading":true}"#,
                ka,
            )
            .await
        }
        Err(e) => {

            cfg.reload_inflight.store(false, Ordering::Release);
            tracing::warn!(cmd = %argv.join(" "), %e, "gateway reload spawn failed");
            respond::send(
                stream,
                500,
                "Internal Server Error",
                &[("Content-Type", "application/json")],
                br#"{"reloading":false,"error":"spawn failed"}"#,
                ka,
            )
            .await
        }
    }
}

async fn clash_up(stream: &mut TcpStream, cfg: &ServerConfig, ka: bool) -> io::Result<()> {
    let Some(ctl) = cfg.clash_control.clone() else {
        return respond::send(
            stream,
            503,
            "Service Unavailable",
            &[JSON],
            br#"{"running":false,"error":"clash disabled in this mode"}"#,
            ka,
        )
        .await;
    };

    match tokio::task::spawn_blocking(move || ctl.ensure_up()).await {
        Ok(Ok(spawned)) => {
            let body: &[u8] = if spawned {
                br#"{"running":true,"spawned":true}"#
            } else {
                br#"{"running":true,"spawned":false}"#
            };
            respond::send(stream, 200, "OK", &[JSON], body, ka).await
        }
        Ok(Err(e)) => {
            tracing::warn!(%e, "clash ensure_up failed");
            respond::send(
                stream,
                500,
                "Internal Server Error",
                &[JSON],
                br#"{"running":false,"error":"spawn failed"}"#,
                ka,
            )
            .await
        }
        Err(e) => {
            tracing::warn!(%e, "clash ensure_up task join failed");
            respond::send(
                stream,
                500,
                "Internal Server Error",
                &[JSON],
                br#"{"running":false,"error":"internal"}"#,
                ka,
            )
            .await
        }
    }
}

async fn cloudflared_status(
    stream: &mut TcpStream,
    cfg: &ServerConfig,
    ka: bool,
) -> io::Result<()> {
    let Some(src) = cfg.cloudflared.as_ref() else {
        return respond::not_found(stream, ka).await;
    };
    let src = Arc::clone(src);
    let body = tokio::task::spawn_blocking(move || src.status_json())
        .await
        .unwrap_or_else(|_| "{}".to_string());
    respond::send(stream, 200, "OK", &[JSON], body.as_bytes(), ka).await
}

async fn cloudflared_restart(
    stream: &mut TcpStream,
    req: &ReqHead,
    cfg: &ServerConfig,
    ka: bool,
) -> io::Result<()> {
    let Some(src) = cfg.cloudflared.as_ref() else {
        return respond::not_found(stream, ka).await;
    };
    if !req.method.eq_ignore_ascii_case("POST") {
        return respond::send(
            stream,
            405,
            "Method Not Allowed",
            &[JSON, ("Allow", "POST")],
            b"",
            ka,
        )
        .await;
    }
    let src = Arc::clone(src);
    let which = query_param(&req.path, "egress");

    match tokio::task::spawn_blocking(move || src.restart(which.as_deref())).await {
        Ok(Ok(running)) => {
            let body = format!(r#"{{"restarted":true,"running":{running}}}"#);
            respond::send(stream, 200, "OK", &[JSON], body.as_bytes(), ka).await
        }
        Ok(Err(why)) => {
            let body = serde_json::json!({ "restarted": false, "error": why }).to_string();
            respond::send(stream, 409, "Conflict", &[JSON], body.as_bytes(), ka).await
        }
        Err(e) => {
            tracing::warn!(%e, "cloudflared restart task failed");
            respond::send(
                stream,
                500,
                "Internal Server Error",
                &[JSON],
                br#"{"restarted":false,"error":"internal"}"#,
                ka,
            )
            .await
        }
    }
}

async fn cloudflared_logs(stream: &mut TcpStream, cfg: &ServerConfig, ka: bool) -> io::Result<()> {
    let Some(hist) = cfg.cloudflared_log.as_ref() else {
        return respond::not_found(stream, ka).await;
    };
    let body = hist.snapshot_text();
    respond::send(
        stream,
        200,
        "OK",
        &[("Content-Type", "text/plain; charset=utf-8")],
        body.as_bytes(),
        ka,
    )
    .await
}

async fn cloudflared_logs_sse(
    stream: &mut TcpStream,
    cfg: &ServerConfig,
    shutdown: &tokio::sync::watch::Receiver<bool>,
) -> io::Result<()> {
    let Some(hist) = cfg.cloudflared_log.as_ref() else {
        return respond::not_found(stream, false).await;
    };
    let mut rx = hist.subscribe();
    sse::write_headers(stream).await?;
    let mut hb = tokio::time::interval(Duration::from_secs(15));
    hb.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut sd = shutdown.clone();
    loop {
        tokio::select! {
            _ = sd.changed() => { if *sd.borrow() { return Ok(()); } }
            r = rx.recv() => match r {
                Ok(chunk) => sse::event(stream, &chunk).await?,
                Err(RecvError::Lagged(n)) => sse::comment(stream, &format!("lagged {n}")).await?,
                Err(RecvError::Closed) => return Ok(()),
            },
            _ = hb.tick() => sse::comment(stream, "ping").await?,
        }
    }
}

async fn traffic_clear(stream: &mut TcpStream, cfg: &ServerConfig, ka: bool) -> io::Result<()> {
    let Some(src) = cfg.traffic.as_ref() else {
        return respond::not_found(stream, ka).await;
    };
    src.clear();
    respond::send(
        stream,
        200,
        "OK",
        &[("Content-Type", "application/json")],
        br#"{"cleared":true}"#,
        ka,
    )
    .await
}

fn traffic_range(path: &str) -> Result<&'static str, &'static str> {
    let Some((_, query)) = path.split_once('?') else {
        return Ok("all");
    };
    if query.is_empty() {
        return Ok("all");
    }
    let mut range = None;
    for pair in query.split('&') {
        let Some((key, value)) = pair.split_once('=') else {
            return Err("expected range=5m|15m|30m|1h|6h|12h|24h|all");
        };
        if pct_decode(key) != "range" || range.is_some() {
            return Err("only one range parameter is supported");
        }
        range = Some(match pct_decode(value).as_str() {
            "5m" => "5m",
            "15m" => "15m",
            "30m" => "30m",
            "1h" => "1h",
            "6h" => "6h",
            "12h" => "12h",
            "24h" => "24h",
            "all" => "all",
            _ => return Err("expected range=5m|15m|30m|1h|6h|12h|24h|all"),
        });
    }
    Ok(range.unwrap_or("all"))
}

async fn traffic_view(
    stream: &mut TcpStream,
    req: &ReqHead,
    cfg: &ServerConfig,
    ka: bool,
    shutdown: &tokio::sync::watch::Receiver<bool>,
) -> io::Result<bool> {
    if !req.method.eq_ignore_ascii_case("GET") {
        respond::send(
            stream,
            405,
            "Method Not Allowed",
            &[JSON, ("Allow", "GET")],
            br#"{"message":"use GET"}"#,
            ka,
        )
        .await?;
        return Ok(ka);
    }
    let range = match traffic_range(&req.path) {
        Ok(range) => range,
        Err(message) => {
            let body = serde_json::json!({"message": message}).to_string();
            respond::send(stream, 400, "Bad Request", &[JSON], body.as_bytes(), ka).await?;
            return Ok(ka);
        }
    };
    let Some(src) = cfg.traffic.as_ref() else {
        respond::not_found(stream, ka).await?;
        return Ok(ka);
    };
    let Some(snapshot) = traffic_snapshot(src, range).await else {
        respond::send(
            stream,
            501,
            "Not Implemented",
            &[JSON],
            br#"{"message":"range traffic statistics are unavailable"}"#,
            ka,
        )
        .await?;
        return Ok(ka);
    };
    if req.path_only().ends_with("/sse") {
        traffic_view_sse(stream, src, range, snapshot, shutdown).await?;
        Ok(false)
    } else {
        respond::send(
            stream,
            200,
            "OK",
            &[JSON, ("Cache-Control", "no-store")],
            snapshot.as_bytes(),
            ka,
        )
        .await?;
        Ok(ka)
    }
}

const TRAFFIC_VIEW_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

async fn traffic_snapshot(
    src: &Arc<dyn crate::traffic::TrafficSource>,
    range: &'static str,
) -> Option<Arc<String>> {
    let src = Arc::clone(src);
    tokio::task::spawn_blocking(move || src.view_json(range))
        .await
        .ok()
        .flatten()
}

async fn traffic_view_sse(
    stream: &mut TcpStream,
    src: &Arc<dyn crate::traffic::TrafficSource>,
    range: &'static str,
    initial: Arc<String>,
    shutdown: &tokio::sync::watch::Receiver<bool>,
) -> io::Result<()> {
    let mut sd = shutdown.clone();
    let stopped = async {
        loop {
            if *sd.borrow_and_update() || sd.changed().await.is_err() {
                break;
            }
        }
    };
    let send = async {
        tokio::time::timeout(TRAFFIC_VIEW_WRITE_TIMEOUT, async {
            sse::write_headers(stream).await?;
            sse::event(stream, &initial).await
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "traffic SSE write timed out"))??;
        let mut last = initial;
        let mut last_sent = tokio::time::Instant::now();
        let period = src.poll_interval();
        let heartbeat = src.heartbeat_interval();
        let mut tick = tokio::time::interval_at(last_sent + period, period);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            let snapshot = traffic_snapshot(src, range).await.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    "traffic view no longer available",
                )
            })?;
            let changed = !Arc::ptr_eq(&last, &snapshot);
            if changed || last_sent.elapsed() >= heartbeat {
                tokio::time::timeout(TRAFFIC_VIEW_WRITE_TIMEOUT, async {
                    if changed {
                        sse::event(stream, &snapshot).await
                    } else {
                        sse::comment(stream, "ping").await
                    }
                })
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "traffic SSE write timed out")
                })??;
                last_sent = tokio::time::Instant::now();
            }
            last = snapshot;
        }
    };
    tokio::select! {
        biased;
        _ = stopped => Ok(()),
        result = send => result,
    }
}

async fn logs_sse(
    stream: &mut TcpStream,
    req: &ReqHead,
    cfg: &ServerConfig,
    shutdown: &tokio::sync::watch::Receiver<bool>,
) -> io::Result<()> {
    let Some(hub) = cfg.log_tx.as_ref() else {
        return respond::not_found(stream, false).await;
    };
    let mut rx = hub.subscribe();
    sse::write_headers(stream).await?;
    let mut last_sent = 0u64;
    if let Some(from) = replay_from(&req.path, hub.epoch()) {
        sse::event(
            stream,
            &format!(r#"{{"hello":true,"epoch":{}}}"#, hub.epoch()),
        )
        .await?;
        for ev in hub.since(from) {
            sse::event(stream, &ev.to_json()).await?;
            last_sent = ev.seq;
        }
    }
    let mut hb = tokio::time::interval(Duration::from_secs(15));
    hb.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut sd = shutdown.clone();
    loop {
        tokio::select! {
            _ = sd.changed() => { if *sd.borrow() { return Ok(()); } }
            r = rx.recv() => match r {
                Ok(ev) if ev.seq <= last_sent => {}
                Ok(ev) => sse::event(stream, &ev.to_json()).await?,
                Err(RecvError::Lagged(n)) => sse::comment(stream, &format!("lagged {n}")).await?,
                Err(RecvError::Closed) => return Ok(()),
            },
            _ = hb.tick() => sse::comment(stream, "ping").await?,
        }
    }
}

fn replay_from(path: &str, epoch: u64) -> Option<u64> {
    let since = query_param(path, "since")?.parse::<u64>().unwrap_or(0);
    match query_param(path, "epoch").and_then(|e| e.parse::<u64>().ok()) {
        Some(e) if e != epoch => Some(0),
        _ => Some(since),
    }
}

async fn screen_snapshot(stream: &mut TcpStream, cfg: &ServerConfig, ka: bool) -> io::Result<()> {
    let Some(current) = read_screen_async(cfg.screen_dev.clone()).await else {
        return respond::send(
            stream,
            200,
            "OK",
            &[
                ("Content-Type", "text/plain; charset=utf-8"),
                ("X-Screen-Status", "unavailable"),
            ],
            b"",
            ka,
        )
        .await;
    };
    let history = cfg.screen_history.snapshot_text();
    let body = if history.is_empty() { current } else { history };
    respond::send(
        stream,
        200,
        "OK",
        &[("Content-Type", "text/plain; charset=utf-8")],
        body.as_bytes(),
        ka,
    )
    .await
}

async fn screen_sse(
    stream: &mut TcpStream,
    cfg: &ServerConfig,
    shutdown: &tokio::sync::watch::Receiver<bool>,
) -> io::Result<()> {
    let mut rx = cfg.screen_history.subscribe();
    sse::write_headers(stream).await?;
    let mut hb = tokio::time::interval(Duration::from_secs(15));
    hb.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut sd = shutdown.clone();
    loop {
        tokio::select! {
            _ = sd.changed() => { if *sd.borrow() { return Ok(()); } }
            r = rx.recv() => match r {
                Ok(chunk) => sse::event(stream, &chunk).await?,
                Err(RecvError::Lagged(n)) => sse::comment(stream, &format!("lagged {n}")).await?,
                Err(RecvError::Closed) => return Ok(()),
            },
            _ = hb.tick() => sse::comment(stream, "ping").await?,
        }
    }
}

async fn read_screen_async(dev: PathBuf) -> Option<String> {
    tokio::task::spawn_blocking(move || screen::read_screen(&dev).ok())
        .await
        .ok()
        .flatten()
}
#[cfg(test)]
mod tests {
    use super::{etag_of, if_none_match_hits, pct_decode, query_param, replay_from, traffic_range};

    #[test]
    fn traffic_range_is_bounded_and_unambiguous() {
        assert_eq!(traffic_range("/sniffbox/traffic/view"), Ok("all"));
        assert_eq!(traffic_range("/sniffbox/traffic/view?"), Ok("all"));
        for range in ["5m", "15m", "30m", "1h", "6h", "12h", "24h", "all"] {
            assert_eq!(
                traffic_range(&format!("/sniffbox/traffic/view?range={range}")),
                Ok(range)
            );
        }
        assert_eq!(traffic_range("/x?range=%35m"), Ok("5m"));
        for query in [
            "range=",
            "range=2h",
            "range=300",
            "range",
            "range=5m&range=all",
            "range=5m&%72ange=all",
            "foo=all",
            "range=5m&foo=1",
            "range=%FF",
            "range=5m&",
            "range=5m+",
            "range=%",
        ] {
            assert!(traffic_range(&format!("/x?{query}")).is_err(), "{query}");
        }
    }

    #[test]
    fn log_replay_start() {
        let e = 1_700_000_000_000u64;
        assert_eq!(
            replay_from("/sniffbox/logs/sse", e),
            None,
            "no since = live only (old clients)"
        );
        assert_eq!(replay_from("/sniffbox/logs/sse?since=0", e), Some(0));
        assert_eq!(replay_from("/sniffbox/logs/sse?since=42", e), Some(42));
        assert_eq!(
            replay_from(&format!("/sniffbox/logs/sse?since=42&epoch={e}"), e),
            Some(42)
        );
        assert_eq!(
            replay_from("/sniffbox/logs/sse?since=42&epoch=1", e),
            Some(0),
            "gateway restarted: seq numbering restarted too, replay everything"
        );
        assert_eq!(replay_from("/sniffbox/logs/sse?since=junk", e), Some(0));
    }

    #[test]
    fn if_none_match_follows_rfc_weak_comparison() {
        let tag = etag_of(br#"{"proxies":{}}"#);
        assert!(tag.starts_with('"') && tag.ends_with('"'), "{tag}");
        assert_eq!(tag, etag_of(br#"{"proxies":{}}"#), "same body, same tag");
        assert_ne!(
            tag,
            etag_of(br#"{"proxies":{"a":1}}"#),
            "changed body, new tag"
        );

        assert!(if_none_match_hits(tag.as_bytes(), &tag));
        assert!(
            if_none_match_hits(format!("W/{tag}").as_bytes(), &tag),
            "weak comparison"
        );
        assert!(
            if_none_match_hits(format!("\"x\", {tag}").as_bytes(), &tag),
            "a list"
        );
        assert!(if_none_match_hits(b"*", &tag));
        assert!(!if_none_match_hits(b"\"0000\"", &tag));
        assert!(!if_none_match_hits(b"", &tag));
        assert!(
            !if_none_match_hits(&[0xff, 0xfe], &tag),
            "non-UTF-8 never matches"
        );
    }

    #[test]
    fn pct_decode_basic() {
        assert_eq!(pct_decode("abc"), "abc");
        assert_eq!(pct_decode("a+b"), "a b");
        assert_eq!(pct_decode("%2Fx"), "/x");

        assert_eq!(
            pct_decode("%55%6E%69%74%65%64%20%53%74%61%74%65%73"),
            "United States"
        );

        assert_eq!(pct_decode("%zz"), "%zz");
        assert_eq!(pct_decode("%4"), "%4");
    }
    #[test]
    fn query_param_extract() {
        assert_eq!(
            query_param("/sniffbox/proxy?name=abc", "name").as_deref(),
            Some("abc")
        );
        assert_eq!(
            query_param(
                "/sniffbox/proxy?name=%55%6E%69%74%65%64%20%53%74%61%74%65%73",
                "name"
            )
            .as_deref(),
            Some("United States")
        );
        assert_eq!(
            query_param("/sniffbox/proxy?x=1&name=n", "name").as_deref(),
            Some("n")
        );
        assert_eq!(query_param("/sniffbox/proxy", "name"), None);
        assert_eq!(query_param("/sniffbox/proxy?other=1", "name"), None);
    }
}
