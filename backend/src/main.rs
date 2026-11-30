use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use hmac::{Hmac, Mac};
use rusqlite::{types::Value as SqlVal, Connection};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as J};
use std::{
    collections::HashMap,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::sync::Mutex;
use tower_http::services::{ServeDir, ServeFile};

type HmacSha256 = Hmac<sha2::Sha256>;

struct AppState {
    db: Mutex<Connection>,
    bot_token: Option<String>,
}

// ---------- Telegram initData validation ----------

fn validate_init_data(init_data: &str, bot_token: &str) -> Result<J, String> {
    let mut pairs: Vec<(String, String)> = Vec::new();
    let mut hash: Option<String> = None;
    for part in init_data.split('&') {
        let mut it = part.splitn(2, '=');
        let k = it.next().unwrap_or("");
        let v = it.next().unwrap_or("");
        if k == "hash" {
            hash = Some(v.to_string());
        } else {
            pairs.push((k.to_string(), v.to_string()));
        }
    }
    let hash = match hash {
        Some(h) if !h.is_empty() => h,
        _ => return Err("no hash".into()),
    };
    pairs.sort();
    let check_string = pairs
        .iter()
        .map(|(k, v)| format!("{}={}", k, v))
        .collect::<Vec<_>>()
        .join("\n");

    let mut secret = HmacSha256::new_from_slice(b"WebAppData").expect("hmac key");
    secret.update(bot_token.as_bytes());
    let secret_bytes = secret.finalize().into_bytes();

    let mut mac = HmacSha256::new_from_slice(&secret_bytes).expect("hmac key");
    mac.update(check_string.as_bytes());
    let expected = hex::encode(mac.finalize().into_bytes());
    if !fixed_eq(&expected, &hash.to_lowercase()) {
        return Err("bad hash".into());
    }

    // user=... is url-encoded json
    for (k, v) in &pairs {
        if k == "user" {
            let decoded = urldecode(v);
            if let Ok(u) = serde_json::from_str::<J>(&decoded) {
                return Ok(u);
            }
        }
    }
    Err("no user".into())
}

fn fixed_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn urldecode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hi = (bytes[i + 1] as char).to_digit(16);
                let lo = (bytes[i + 2] as char).to_digit(16);
                if let (Some(h), Some(l)) = (hi, lo) {
                    out.push((h * 16 + l) as u8);
                    i += 3;
                    continue;
                }
                out.push(bytes[i]);
                i += 1;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ---------- /api/db ----------

#[derive(Deserialize)]
struct DbReq {
    kind: String,
    sql: String,
    #[serde(default)]
    binds: Vec<J>,
}

fn to_sql_val(v: &J) -> SqlVal {
    match v {
        J::Null => SqlVal::Null,
        J::Bool(b) => SqlVal::Integer(*b as i64),
        J::Number(n) => {
            if let Some(i) = n.as_i64() {
                SqlVal::Integer(i)
            } else {
                SqlVal::Real(n.as_f64().unwrap_or(0.0))
            }
        }
        J::String(s) => SqlVal::Text(s.clone()),
        other => SqlVal::Text(other.to_string()),
    }
}

fn json_to_string(v: rusqlite::types::ValueRef<'_>) -> J {
    use rusqlite::types::ValueRef as V;
    match v {
        V::Null => J::Null,
        V::Integer(i) => json!(i),
        V::Real(f) => json!(f),
        V::Text(t) => J::String(String::from_utf8_lossy(t).into_owned()),
        V::Blob(b) => J::String(String::from_utf8_lossy(b).into_owned()),
    }
}

async fn api_db(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<DbReq>,
) -> impl IntoResponse {
    // Optional Telegram auth: if BOT_TOKEN is set and the client sent initData,
    // an invalid signature is rejected.
    if state.bot_token.is_some() {
        if let Some(init) = headers.get("x-telegram-init-data").and_then(|v| v.to_str().ok()) {
            if !init.is_empty() {
                if let Err(e) = validate_init_data(init, state.bot_token.as_deref().unwrap()) {
                    return Json(json!({"success": false, "message": format!("auth failed: {}", e)}));
                }
            }
        }
    }

    let sql = req.sql.trim().to_string();
    if sql.is_empty() || sql.len() > 1_000_000 {
        return Json(json!({"success": false, "message": "bad sql"}));
    }
    let lower = sql.to_lowercase();
    if lower.starts_with("pragma")
        || lower.starts_with("attach")
        || lower.starts_with("detach")
        || lower.contains(";pragma")
        || lower.contains(";attach")
    {
        return Json(json!({"success": false, "message": "sql not allowed"}));
    }
    if req.binds.len() > 200 {
        return Json(json!({"success": false, "message": "too many binds"}));
    }
    let params: Vec<SqlVal> = req.binds.iter().map(to_sql_val).collect();
    let kind = req.kind.as_str();
    let sql_owned = sql.clone();

    let conn = state.db.lock().await;
    let result: Result<J, String> = tokio::task::block_in_place(|| {
        let mut stmt = match conn.prepare(&sql_owned) {
            Ok(s) => s,
            Err(e) => return Err(e.to_string()),
        };
        let cols: Vec<String> = stmt
            .column_names()
            .into_iter()
            .map(|s| s.to_string())
            .collect();
        let mut rows_out: Vec<J> = Vec::new();
        if kind == "query" {
            let mut rows = match stmt.query(rusqlite::params_from_iter(params.iter())) {
                Ok(r) => r,
                Err(e) => return Err(e.to_string()),
            };
            loop {
                match rows.next() {
                    Ok(Some(row)) => {
                        let mut obj = serde_json::Map::new();
                        for (i, col) in cols.iter().enumerate() {
                            let v = row
                                .get_ref(i)
                                .map(json_to_string)
                                .unwrap_or(J::Null);
                            obj.insert(col.clone(), v);
                        }
                        rows_out.push(J::Object(obj));
                    }
                    Ok(None) => break,
                    Err(e) => return Err(e.to_string()),
                }
            }
            Ok(json!({"success": true, "data": rows_out}))
        } else if kind == "execute" {
            match stmt.execute(rusqlite::params_from_iter(params.iter())) {
                Ok(_) => Ok(json!({"success": true, "message": "ok"})),
                Err(e) => Err(e.to_string()),
            }
        } else {
            Err("kind must be query or execute".into())
        }
    });

    match result {
        Ok(v) => Json(v),
        Err(message) => Json(json!({"success": false, "message": message})),
    }
}

// ---------- /api/sync (avatar / banner / settings per user) ----------

#[derive(Deserialize)]
struct SyncQuery {
    key: Option<String>,
    init_data: Option<String>,
}

#[derive(Deserialize)]
struct SyncPost {
    key: String,
    data: J,
    #[serde(default)]
    init_data: String,
}

fn sync_key_allowed(key: &str) -> bool {
    !key.is_empty() && key.len() <= 128
}

async fn sync_get(
    State(state): State<Arc<AppState>>,
    Query(q): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    let key = match q.get("key").map(|s| s.as_str()) {
        Some(k) if sync_key_allowed(k) => k.to_string(),
        _ => return Json(json!({"success": false, "message": "bad key"})),
    };
    if let Some(token) = &state.bot_token {
        if let Some(init) = q.get("init_data") {
            if !init.is_empty() && validate_init_data(init, token).is_err() {
                return Json(json!({"success": false, "message": "auth failed"}));
            }
        }
    }
    let conn = state.db.lock().await;
    let res: Result<String, String> = tokio::task::block_in_place(|| {
        conn.query_row(
            "select data from sync_store where key = ?1",
            [&key],
            |row| row.get(0),
        )
        .map_err(|e| e.to_string())
    });
    match res {
        Ok(data) => {
            let parsed: J = serde_json::from_str(&data).unwrap_or(json!({}));
            Json(json!({"success": true, "data": parsed}))
        }
        Err(_) => Json(json!({"success": true, "data": {}})),
    }
}

async fn sync_post(
    State(state): State<Arc<AppState>>,
    Json(body): Json<SyncPost>,
) -> impl IntoResponse {
    if !sync_key_allowed(&body.key) {
        return (StatusCode::OK, Json(json!({"success": false, "message": "bad key"}))).into_response();
    }
    if let Some(token) = &state.bot_token {
        if !body.init_data.is_empty() && validate_init_data(&body.init_data, token).is_err() {
            return (
                StatusCode::OK,
                Json(json!({"success": false, "message": "auth failed"})),
            )
                .into_response();
        }
    }
    let data = match serde_json::to_string(&body.data) {
        Ok(s) if s.len() <= 2_000_000 => s,
        _ => {
            return (
                StatusCode::OK,
                Json(json!({"success": false, "message": "data too large"})),
            )
                .into_response()
        }
    };
    let key = body.key;
    let conn = state.db.lock().await;
    let res: Result<usize, String> = tokio::task::block_in_place(|| {
        conn.execute(
            "insert into sync_store (key, data, updated_at) values (?1, ?2, strftime('%s','now'))
             on conflict(key) do update set data = excluded.data, updated_at = excluded.updated_at",
            [&key, &data],
        )
        .map_err(|e| e.to_string())
    });
    match res {
        Ok(_) => Json(json!({"success": true})).into_response(),
        Err(message) => Json(json!({"success": false, "message": message})).into_response(),
    }
}

async fn health() -> impl IntoResponse {
    Json(json!({"ok": true, "service": "black-shop-rust"}))
}

// ---------- schema & seed ----------

fn init_db(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.execute_batch(
        "create table if not exists products (
            id text primary key,
            name text not null default '',
            description text not null default '',
            category text not null default 'virts',
            price real not null default 0,
            old_price real,
            stock integer not null default 0,
            badge text not null default '',
            image_url text not null default '',
            status text not null default 'active',
            sales_count integer not null default 0,
            created_at integer not null default 0,
            updated_at integer not null default 0
        );
        create table if not exists shop_orders (
            id text primary key,
            items_json text not null default '[]',
            total real not null default 0,
            status text not null default 'new',
            contact text not null default '',
            customer_note text not null default '',
            display_name text not null default '',
            buyer_login text not null default '',
            buyer_id text not null default '',
            created_at integer not null default 0,
            updated_at integer not null default 0
        );
        create table if not exists orders (
            id text primary key,
            items_json text not null default '[]',
            total real not null default 0,
            status text not null default 'new',
            contact text not null default '',
            customer_note text not null default '',
            display_name text not null default '',
            business_user_id text not null default '',
            created_at integer not null default 0,
            updated_at integer not null default 0
        );
        create table if not exists shop_users (
            id text primary key,
            login text not null default '',
            nickname text not null default '',
            contact text not null default '',
            pass_hash text not null default '',
            pass_salt text not null default '',
            role text not null default 'user',
            created_at integer not null default 0,
            updated_at integer not null default 0
        );
        create table if not exists user_bans (
            id text primary key,
            login text not null default '',
            reason text not null default '',
            banned_by text not null default '',
            active integer not null default 1,
            created_at integer not null default 0
        );
        create table if not exists user_profiles (
            id text primary key,
            nickname text not null default '',
            avatar_url text not null default '',
            contact text not null default '',
            created_at integer not null default 0,
            updated_at integer not null default 0
        );
        create table if not exists cart_items (
            id text primary key,
            product_id text not null default '',
            quantity integer not null default 1,
            created_at integer not null default 0
        );
        create table if not exists favorites (
            id text primary key,
            product_id text not null default '',
            created_at integer not null default 0
        );
        create table if not exists sync_store (
            key text primary key,
            data text not null default '{}',
            updated_at integer not null default 0
        );",
    )
}

fn migrate(conn: &Connection) {
    // Старые базы могли быть созданы без колонки business_user_id в orders.
    let _ = conn.execute_batch(
        "alter table orders add column business_user_id text not null default '';",
    );
}

fn seed_demo_products(conn: &Connection) {
    let count: i64 = conn
        .query_row("select count(*) from products", [], |r| r.get(0))
        .unwrap_or(0);
    if count > 0 {
        return;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    let demo = [
        ("demo-virts-1", "Вирты 1 000 000$", "Быстрое начисление виртуальной валюты Black Russia. 5–15 минут после оплаты.", "virts", 199.0, Some(299.0), 100, "ХИТ"),
        ("demo-acc-1", "Аккаунт с прокачкой (30 дней)", "Прокачанный аккаунт, полный доступ по почте. Гарантия сделки.", "accounts", 499.0, Some(699.0), 10, "-30%"),
        ("demo-don-1", "Донат-аккаунт (полный доступ)", "Аккаунт с донатом и редкими предметами. Проверка при получении.", "accounts", 1499.0, None, 5, "ТОП"),
    ];
    for (id, name, desc, cat, price, old, stock, badge) in demo {
        let _ = conn.execute(
            "insert into products (id, name, description, category, price, old_price, stock, badge, image_url, status, sales_count, created_at, updated_at)
             values (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, '', 'active', 0, ?9, ?9)",
            rusqlite::params![id, name, desc, cat, price, old, stock, badge, now],
        );
    }
}

// ---------- main ----------

#[tokio::main]
async fn main() {
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(8080);
    let db_path =
        PathBuf::from(std::env::var("DB_PATH").unwrap_or_else(|_| "./data/blackshop.db".into()));
    if let Some(parent) = db_path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    let conn = Connection::open(&db_path).expect("open sqlite");
    let _ = conn.execute_batch("pragma journal_mode = wal;");
    init_db(&conn).expect("init schema");
    migrate(&conn);
    seed_demo_products(&conn);

    let frontend_dir = PathBuf::from(
        std::env::var("FRONTEND_DIR").unwrap_or_else(|_| "./frontend".into()),
    );
    assert!(
        Path::new(&frontend_dir).join("index.html").exists(),
        "frontend dir with index.html not found: {:?}",
        frontend_dir
    );

    let bot_token = std::env::var("BOT_TOKEN").ok().filter(|s| !s.is_empty());

    let state = Arc::new(AppState {
        db: Mutex::new(conn),
        bot_token,
    });

    let index_file = frontend_dir.join("index.html");
    let static_files = ServeDir::new(&frontend_dir)
        .append_index_html_on_directories(true)
        .fallback(ServeFile::new(&index_file));

    let app = Router::new()
        .route("/api/db", post(api_db))
        .route("/api/sync", get(sync_get).post(sync_post))
        .route("/api/health", get(health))
        .fallback_service(static_files)
        .with_state(state);

    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    println!("Black Shop (Rust) listening on http://{}", addr);
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("bind port");
    axum::serve(listener, app.into_make_service())
        .await
        .expect("server error");
}
