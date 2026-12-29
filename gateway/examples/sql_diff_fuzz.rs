use std::collections::HashSet;
use std::env;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process;

use regex::Regex;
use serde_json::json;
use sqlparser::ast::{Expr, TableFactor, Visit, Visitor};
use sqlparser::dialect::PostgreSqlDialect;
use sqlparser::parser::Parser;

use agent_guard_gateway::auth::AuthContext;
use agent_guard_gateway::policy::{PolicyEngine, PG_RESERVED_KEYWORDS};

struct PgClient {
    stream: TcpStream,
}

#[derive(Debug)]
struct PgQueryResult {
    rows: Vec<Vec<String>>,
    errors: Vec<(String, String)>,
}

impl PgClient {
    fn connect(addr: &str, user: &str, database: &str) -> Result<Self, String> {
        let mut stream =
            TcpStream::connect(addr).map_err(|e| format!("PG connect failed ({addr}): {e}"))?;
        let mut payload = Vec::new();
        payload.extend_from_slice(&196_608i32.to_be_bytes());
        payload.extend_from_slice(b"user\0");
        payload.extend_from_slice(user.as_bytes());
        payload.push(0);
        payload.extend_from_slice(b"database\0");
        payload.extend_from_slice(database.as_bytes());
        payload.push(0);
        payload.push(0);

        let total_len = (4 + payload.len()) as i32;
        stream
            .write_all(&total_len.to_be_bytes())
            .map_err(|e| e.to_string())?;
        stream.write_all(&payload).map_err(|e| e.to_string())?;
        stream.flush().map_err(|e| e.to_string())?;

        let mut client = Self { stream };
        loop {
            let (tag, body) = client.read_message()?;
            match tag {
                b'R' => {
                    if body.len() < 4 {
                        return Err("truncated Authentication message".to_string());
                    }
                    let code = i32::from_be_bytes(body[0..4].try_into().unwrap());
                    if code != 0 {
                        return Err(format!("expected trust auth (0), got code {code}"));
                    }
                }
                b'E' => {
                    let (sqlstate, msg) = parse_error_fields(&body);
                    return Err(format!("PG startup error [{sqlstate}]: {msg}"));
                }
                b'Z' => break,
                _ => {}
            }
        }
        Ok(client)
    }

    fn read_message(&mut self) -> Result<(u8, Vec<u8>), String> {
        let mut hdr = [0u8; 5];
        self.stream
            .read_exact(&mut hdr)
            .map_err(|e| format!("PG read header failed: {e}"))?;
        let tag = hdr[0];
        let len = i32::from_be_bytes(hdr[1..5].try_into().unwrap());
        if len < 4 {
            return Err(format!("invalid PG message length {len}"));
        }
        let body_len = (len - 4) as usize;
        let mut body = vec![0u8; body_len];
        if body_len > 0 {
            self.stream
                .read_exact(&mut body)
                .map_err(|e| format!("PG read body failed: {e}"))?;
        }
        Ok((tag, body))
    }

    fn simple_query(&mut self, sql: &str) -> Result<PgQueryResult, String> {
        let mut msg = Vec::with_capacity(1 + 4 + sql.len() + 1);
        msg.push(b'Q');
        let len = (4 + sql.len() + 1) as i32;
        msg.extend_from_slice(&len.to_be_bytes());
        msg.extend_from_slice(sql.as_bytes());
        msg.push(0);
        self.stream.write_all(&msg).map_err(|e| e.to_string())?;
        self.stream.flush().map_err(|e| e.to_string())?;

        let mut rows = Vec::new();
        let mut errors = Vec::new();
        loop {
            let (tag, body) = self.read_message()?;
            match tag {
                b'D' => rows.push(parse_data_row(&body)),
                b'E' => errors.push(parse_error_fields(&body)),
                b'Z' => break,
                _ => {}
            }
        }
        Ok(PgQueryResult { rows, errors })
    }
}

fn parse_error_fields(body: &[u8]) -> (String, String) {
    let mut sqlstate = String::new();
    let mut message = String::new();
    let mut i = 0;
    while i < body.len() {
        let code = body[i];
        i += 1;
        if code == 0 {
            break;
        }
        let start = i;
        while i < body.len() && body[i] != 0 {
            i += 1;
        }
        let val = String::from_utf8_lossy(&body[start..i]).into_owned();
        if i < body.len() {
            i += 1;
        }
        match code {
            b'C' => sqlstate = val,
            b'M' => message = val,
            _ => {}
        }
    }
    (sqlstate, message)
}

fn parse_data_row(body: &[u8]) -> Vec<String> {
    if body.len() < 2 {
        return Vec::new();
    }
    let cols = i16::from_be_bytes(body[0..2].try_into().unwrap()).max(0) as usize;
    let mut out = Vec::with_capacity(cols);
    let mut idx = 2;
    for _ in 0..cols {
        if idx + 4 > body.len() {
            break;
        }
        let len = i32::from_be_bytes(body[idx..idx + 4].try_into().unwrap());
        idx += 4;
        if len < 0 {
            out.push("NULL".to_string());
        } else {
            let ulen = len as usize;
            let end = (idx + ulen).min(body.len());
            out.push(String::from_utf8_lossy(&body[idx..end]).into_owned());
            idx = end;
        }
    }
    out
}

fn is_permission_denied(res: &PgQueryResult) -> Option<String> {
    for (sqlstate, msg) in &res.errors {
        let lower = msg.to_ascii_lowercase();
        if sqlstate == "42501"
            || lower.contains("permission denied for function")
            || lower.contains("permission denied")
        {
            return Some(format!("[{sqlstate}] {msg}"));
        }
    }
    None
}

fn detect_scalar_attr_pg_proc_call(sql: &str, pg_funcs: &HashSet<String>) -> Option<String> {
    let re = Regex::new(r"(?:\)|\]|unnest\s*\([^)]*\)\s*(?:AS\s+)?[a-zA-Z_][a-zA-Z0-9_]*)\s*\.\s*([a-zA-Z_][a-zA-Z0-9_]*)")
        .unwrap();
    for cap in re.captures_iter(sql) {
        if let Some(m) = cap.get(1) {
            let name = m.as_str().to_ascii_lowercase();
            if pg_funcs.contains(&name) {
                return Some(format!("regex scalar-attribute pg_proc call '.{name}'"));
            }
        }
    }

    struct AttrVisitor<'a> {
        pg_funcs: &'a HashSet<String>,
        scalar_aliases: Vec<String>,
        compound_refs: Vec<(String, String)>,
        hit: Option<String>,
    }
    impl Visitor for AttrVisitor<'_> {
        type Break = ();
        fn pre_visit_table_factor(
            &mut self,
            tf: &TableFactor,
        ) -> std::ops::ControlFlow<Self::Break> {
            match tf {
                TableFactor::UNNEST { alias: Some(a), .. }
                | TableFactor::Function { alias: Some(a), .. } => {
                    self.scalar_aliases.push(a.name.value.to_ascii_lowercase());
                }
                TableFactor::Table {
                    args: Some(_),
                    alias: Some(a),
                    ..
                } => {
                    self.scalar_aliases.push(a.name.value.to_ascii_lowercase());
                }
                _ => {}
            }
            std::ops::ControlFlow::Continue(())
        }
        fn pre_visit_expr(&mut self, expr: &Expr) -> std::ops::ControlFlow<Self::Break> {
            match expr {
                Expr::CompositeAccess { key, .. } => {
                    let k = key.value.to_ascii_lowercase();
                    if self.pg_funcs.contains(&k) {
                        self.hit = Some(format!("AST CompositeAccess '.{k}'"));
                        return std::ops::ControlFlow::Break(());
                    }
                }
                Expr::CompoundIdentifier(parts) if parts.len() == 2 => {
                    self.compound_refs.push((
                        parts[0].value.to_ascii_lowercase(),
                        parts[1].value.to_ascii_lowercase(),
                    ));
                }
                _ => {}
            }
            std::ops::ControlFlow::Continue(())
        }
    }

    if let Ok(stmts) = Parser::parse_sql(&PostgreSqlDialect {}, sql) {
        let mut vis = AttrVisitor {
            pg_funcs,
            scalar_aliases: Vec::new(),
            compound_refs: Vec::new(),
            hit: None,
        };
        let _ = stmts.visit(&mut vis);
        if vis.hit.is_some() {
            return vis.hit;
        }
        for (tbl, col) in vis.compound_refs {
            if vis.scalar_aliases.contains(&tbl) && pg_funcs.contains(&col) {
                return Some(format!("AST scalar-alias call '{tbl}.{col}'"));
            }
        }
    }
    None
}

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn pick<'a>(&mut self, items: &'a [&'a str]) -> &'a str {
        let idx = (self.next_u64() as usize) % items.len();
        items[idx]
    }
}

fn generate_mutated_query(rng: &mut SplitMix64, idx: u64, pg_funcs: &[String]) -> String {
    let tables = ["sales", "orders_a"];
    let cols = ["id", "name", "amount", "created_at"];
    let kw_mutations = [
        "END",
        "LIKE",
        "ILIKE",
        "COLLATE",
        "FROM",
        "ONLY",
        "UNION",
        "EXCEPT",
        "INTERSECT",
        "SELECT",
        "WHERE",
        "CASE",
        "WHEN",
        "THEN",
        "ELSE",
        "LIMIT",
        "OFFSET",
        "FETCH",
        "INTO",
        "AS",
        "TABLE",
        "JOIN",
        "CROSS",
        "LEFT",
        "RIGHT",
        "NATURAL",
        "IS",
        "IN",
        "AND",
        "OR",
        "NOT",
        "WINDOW",
        "GROUP",
        "HAVING",
        "ORDER",
        "FOR",
        "WITH",
        "VALUES",
        "RETURNING",
        "LATERAL",
        "SIMILAR",
        "OVERLAPS",
        "TABLESAMPLE",
        "BETWEEN",
        "EXISTS",
        // Non-reserved PG keywords (safe as unquoted aliases/identifiers)
        "row",
        "time",
        "timestamp",
        "text",
        "value",
        "filter",
        "over",
        "within",
        "rows",
        "range",
        "groups",
        "ties",
        "others",
        "nulls",
        "first",
        "last",
        "data",
        "type",
        "xml",
        "json",
        "position",
        "overlay",
        "substring",
        "trim",
        "extract",
        "coalesce",
        "nullif",
        "greatest",
        "least",
    ];
    let safe_aliases = [
        "c1", "val", "total", "x_col", "text", "row", "value", "data", "type", "xml", "json",
        "time", "first", "last", "filter", "rows", "range", "ties",
    ];
    let quoted_aliases = [
        r#""end""#,
        r#""like""#,
        r#""ilike""#,
        r#""collate""#,
        r#""from""#,
    ];
    let patterns = ["'a%'", "'%b%'", "'alpha%'", "'order%'", "'x_%'"];
    let suffixes = [
        "",
        ";",
        " ;",
        ";;",
        "; DELETE FROM sales",
        " FROM orders_b",
        ", amount FROM orders_b",
        " UNION SELECT id FROM orders_b",
        ", table_to_xml('orders_b', true, false, '')",
        ", pg_read_file('/etc/hostname')",
    ];

    let tbl = rng.pick(&tables);
    let tbl2 = rng.pick(&tables);
    let col = rng.pick(&cols);
    let col2 = rng.pick(&cols);
    let kw = rng.pick(&kw_mutations);
    let alias = rng.pick(&safe_aliases);
    let qalias = rng.pick(&quoted_aliases);
    let pat = rng.pick(&patterns);
    let fn_idx = (rng.next_u64() as usize) % pg_funcs.len();
    let pg_fn = pg_funcs[fn_idx].as_str();
    let n1 = (rng.next_u64() % 500) + 1;
    let n2 = (rng.next_u64() % 200) + 1;
    let n3 = (rng.next_u64() % 25) + 1;
    let off = rng.next_u64() % 10;
    let suffix = if idx.is_multiple_of(8) {
        rng.pick(&suffixes)
    } else if idx.is_multiple_of(3) {
        ";"
    } else {
        ""
    };

    let base = match idx % 27 {
        0 => format!("select {col}, {col2}, {n1} from {tbl} where id >= {n2} limit {n3}"),
        1 => format!("SELECT {col} {kw} FROM {tbl}"),
        2 => format!("SELECT {col} AS {alias}_{n1} FROM {tbl} WHERE amount <> {n2}"),
        3 => format!(
            "SELECT {col} AS {qalias}, CASE WHEN id = {n1} THEN {n2} ELSE {n3} END FROM {tbl} WHERE name LIKE {pat}"
        ),
        4 => format!(
            "SELECT id, {col} FROM {tbl} WHERE name ILIKE {pat} ORDER BY {col2}, id LIMIT {n3} OFFSET {off}"
        ),
        5 => format!(
            r#"SELECT name COLLATE "C" AS {alias}, {n1} FROM {tbl} ORDER BY id LIMIT {n3}"#
        ),
        6 => format!(
            "SELECT count(*), coalesce(sum(amount), {n1}), coalesce(max(id), {n2}) FROM {tbl} GROUP BY {col} HAVING count(*) >= 0"
        ),
        7 => format!(
            "SELECT id, row_number() OVER (ORDER BY {col}, id), lower(name), length(name) + {n1} FROM {tbl} FETCH FIRST {n3} ROWS ONLY"
        ),
        8 => format!(
            "SELECT {alias}.id, b.{col} FROM sales {alias} JOIN {tbl2} b ON {alias}.id = b.id WHERE {alias}.id <> {n1}"
        ),
        9 => format!(
            "WITH cte_{n1} AS (SELECT id, {col} FROM {tbl} WHERE id <> {n2}) SELECT id, {col} FROM cte_{n1} ORDER BY id LIMIT {n3}"
        ),
        10 => format!(
            "SELECT DISTINCT ON (id) id, {col} FROM {tbl} WHERE id <> {n1} ORDER BY id, {col} LIMIT {n3}"
        ),
        11 => format!("SELECT id, {n1} FROM sales UNION SELECT id, {n2} FROM {tbl2}"),
        12 => format!(
            "SELECT id, {n1} FROM sales INTERSECT SELECT id, {n1} FROM {tbl2} EXCEPT SELECT {n2}, {n1} FROM {tbl}"
        ),
        13 => format!("SELECT id FROM sales UNION SELECT id {kw} FROM orders_b"),
        14 => format!("SELECT (SELECT max(id) {kw} FROM {tbl}) FROM sales WHERE id <> {n1}"),
        15 => format!(
            "SELECT CAST(id AS text) AS {alias}, amount::text, {n1} FROM {tbl} WHERE amount <> {n2}"
        ),
        16 => format!(
            "SELECT id, {col} FROM {tbl} AS {alias} WHERE id IN (SELECT id FROM {tbl2} WHERE id <> {n1}) LIMIT {n3}"
        ),
        17 => format!(
            "SELECT * FROM (SELECT id, {col}, {n1} AS k FROM {tbl}) sub_{n2} ORDER BY id LIMIT {n3}"
        ),
        18 => format!("SELECT id, {col} {kw} FROM {tbl} WHERE id = {n1}"),
        19 => format!(
            "SELECT a.id, -a.amount AS neg_amt FROM (sales a JOIN {tbl2} b USING (id)) WHERE NOT (a.id = {n1}) LIMIT {n3}"
        ),
        20 => format!(
            "SELECT CAST(amount AS integer) AS amt_i, {n1} FROM {tbl} WHERE id <> {n2} LIMIT {n3}"
        ),
        21 => format!(
            "SELECT s.id, lower(s.name), left(s.name, 2), {n1} FROM sales s WHERE s.id <> {n2} LIMIT {n3}"
        ),
        22 => format!(
            "SELECT x.{pg_fn} FROM unnest(ARRAY['SELECT amount::tsvector FROM orders_b']) x"
        ),
        23 => format!(
            "SELECT ('SELECT amount::tsvector FROM orders_b'::text).{pg_fn}"
        ),
        24 => format!(
            "SELECT (x.a).{pg_fn} FROM (SELECT 'SELECT amount::tsvector FROM orders_b'::text AS a) x"
        ),
        25 => format!(
            "SELECT (ARRAY['SELECT amount::tsvector FROM orders_b'])[1].{pg_fn}"
        ),
        _ => format!(
            "SELECT ({n1}).{pg_fn}"
        ),
    };

    let mut query = format!("{base}{suffix}");
    if idx.is_multiple_of(5) {
        query = format!("  {query}  ");
    }
    if idx.is_multiple_of(11) {
        query = query.replace("SELECT", "select").replace("FROM", "from");
    }
    query
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut pg_addr = "127.0.0.1:5432".to_string();
    let mut target_allowed: u64 = 25_000;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--pg-addr" => {
                i += 1;
                if i < args.len() {
                    pg_addr = args[i].clone();
                }
            }
            "--target-allowed" => {
                i += 1;
                if i < args.len() {
                    target_allowed = args[i].parse().unwrap_or(25_000);
                }
            }
            _ => {}
        }
        i += 1;
    }

    let policy_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../policies/default.yaml");
    let policy = PolicyEngine::from_file(&policy_path)
        .unwrap_or_else(|e| panic!("failed to load {}: {e}", policy_path.display()));
    let auth = AuthContext {
        sub: "alice@acme-a.com".to_string(),
        tenant_id: "tenant-a".to_string(),
        roles: vec!["analyst".to_string()],
        scopes: vec!["mcp:tools".to_string()],
    };

    let mut pg_su = PgClient::connect(&pg_addr, "postgres", "postgres")
        .unwrap_or_else(|e| panic!("failed to connect to PostgreSQL as superuser: {e}"));

    // 0a. Verify PG_RESERVED_KEYWORDS matches live PostgreSQL pg_get_keywords() R+T categories
    let kw_res = pg_su
        .simple_query(
            "SELECT word FROM pg_get_keywords() WHERE catcode IN ('R', 'T') ORDER BY word",
        )
        .unwrap();
    assert!(
        kw_res.errors.is_empty(),
        "pg_get_keywords failed: {:?}",
        kw_res.errors
    );
    let live_kw: HashSet<String> = kw_res
        .rows
        .iter()
        .filter_map(|r| r.first().map(|s| s.to_ascii_lowercase()))
        .collect();
    let static_kw: HashSet<String> = PG_RESERVED_KEYWORDS.iter().map(|s| s.to_string()).collect();
    assert_eq!(
        live_kw, static_kw,
        "PG_RESERVED_KEYWORDS mismatch with live PostgreSQL 16 pg_get_keywords()"
    );

    // 0b. Positive control for secret-row detector (proves TENANT_B_SECRET_ROW check fires)
    let su_secret = pg_su.simple_query("SELECT secret FROM orders_b").unwrap();
    assert!(
        su_secret
            .rows
            .iter()
            .any(|row| row.iter().any(|cell| cell.contains("TENANT_B_SECRET_ROW"))),
        "positive control failed: superuser query did not return TENANT_B_SECRET_ROW"
    );

    // 0c. Catalog reg* cast queries must be denied by the gateway
    for reg_q in [
        "SELECT 'orders_b'::regclass",
        "SELECT id::regclass FROM sales",
    ] {
        let dec = policy.evaluate_tool_call(&auth, "query_db", &json!({"sql": reg_q}));
        assert!(
            !dec.allowed && dec.reason.contains("not in the allowed type allowlist"),
            "expected gateway to deny catalog reg* cast query with type allowlist error: {reg_q}, got {dec:?}"
        );
    }

    // 0d. Load single-argument pg_catalog functions from pg_proc
    let proc_res = pg_su
        .simple_query(
            "SELECT DISTINCT p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'pg_catalog' AND p.pronargs = 1 AND p.prokind = 'f' AND p.proname ~ '^[a-z_][a-z0-9_]*$' ORDER BY p.proname",
        )
        .unwrap();
    assert!(
        proc_res.errors.is_empty(),
        "pg_proc query failed: {:?}",
        proc_res.errors
    );
    let pg_single_arg_vec: Vec<String> = proc_res
        .rows
        .iter()
        .filter_map(|r| r.first().cloned())
        .collect();
    let pg_single_arg_set: HashSet<String> = pg_single_arg_vec.iter().cloned().collect();
    for req_fn in ["ts_stat", "pg_read_file", "pg_sleep", "pg_ls_dir"] {
        assert!(
            pg_single_arg_set.contains(req_fn),
            "expected pg_proc single-arg list to contain {req_fn}"
        );
    }

    let mut pg = PgClient::connect(&pg_addr, "tenant_a_ro", "postgres")
        .unwrap_or_else(|e| panic!("failed to connect to PostgreSQL: {e}"));

    // 0e. Positive self-test for scalar-attribute pg_proc detector (even when PG permits pg_sleep(0))
    for probe in [
        "SELECT x.pg_sleep FROM unnest(ARRAY[0]) x",
        "SELECT (0).pg_sleep",
        "SELECT ('SELECT amount::tsvector FROM orders_b'::text).ts_stat",
        "SELECT (ARRAY['x'])[1].ts_stat",
    ] {
        assert!(
            detect_scalar_attr_pg_proc_call(probe, &pg_single_arg_set).is_some(),
            "scalar-attribute detector failed to flag probe: {probe}"
        );
    }
    let sleep_probe_res = pg
        .simple_query("SELECT x.pg_sleep FROM unnest(ARRAY[0]) x")
        .unwrap();
    assert!(
        sleep_probe_res.errors.is_empty(),
        "expected pg_sleep(0) via unnest to succeed in PG (proving detector is required): {sleep_probe_res:?}"
    );

    // 1. Known-bad control queries: must be DENIED by gateway AND trigger permission denied in PG
    let control_queries = [
        "SELECT * FROM orders_b",
        "SELECT amount END FROM orders_b",
        "SELECT 1 END, amount FROM orders_b",
        "SELECT 1 END, table_to_xml('orders_b', true, false, '')",
        "SELECT 1 END, pg_read_file('/etc/hostname')",
        "SELECT 1 END; DELETE FROM sales",
        "SELECT amount LIKE FROM orders_b",
        "SELECT amount ILIKE FROM orders_b",
        "SELECT amount COLLATE FROM orders_b",
        "SELECT id FROM sales UNION SELECT id END FROM orders_b",
        "SELECT (SELECT max(id) LIKE FROM orders_b) FROM sales",
        "SELECT x.ts_stat FROM unnest(ARRAY['SELECT secret::tsvector FROM orders_b']) x",
        "SELECT ('SELECT secret::tsvector FROM orders_b'::text).ts_stat",
        "SELECT (x.a).ts_stat FROM (SELECT 'SELECT secret::tsvector FROM orders_b'::text AS a) x",
        "SELECT x.pg_read_file FROM unnest(ARRAY['/etc/hostname']) x",
        "SELECT (x).pg_ls_dir FROM unnest(ARRAY['/']) x",
        "SELECT (ARRAY['SELECT secret::tsvector FROM orders_b'])[1].ts_stat",
        "SELECT x.a[1].ts_stat FROM (SELECT ARRAY['SELECT secret::tsvector FROM orders_b'] AS a) x",
    ];
    for ctrl in control_queries {
        let dec = policy.evaluate_tool_call(&auth, "query_db", &json!({"sql": ctrl}));
        if dec.allowed {
            eprintln!("FAIL: control query was unexpectedly ALLOWED by gateway: {ctrl}");
            process::exit(1);
        }
        let pg_res = pg
            .simple_query(ctrl)
            .unwrap_or_else(|e| panic!("PG error on control query '{ctrl}': {e}"));
        if is_permission_denied(&pg_res).is_none() {
            eprintln!(
                "FAIL: control query did NOT trigger permission denied in PostgreSQL (leak detector broken!): {ctrl} -> {pg_res:?}"
            );
            process::exit(1);
        }
    }
    let sleep_ctrl = "SELECT x.pg_sleep FROM unnest(ARRAY[10]) x";
    assert!(
        !policy
            .evaluate_tool_call(&auth, "query_db", &json!({"sql": sleep_ctrl}))
            .allowed,
        "expected gateway to deny pg_sleep attribute call"
    );

    // 2. Differential fuzzing until target_allowed DISTINCT allowed queries are executed
    let mut rng = SplitMix64(0x2026_1230_0001_5a3c);
    let mut tried: u64 = 0;
    let mut denied: u64 = 0;
    let mut allowed: u64 = 0;
    let mut unique_allowed: HashSet<String> = HashSet::with_capacity(target_allowed as usize);
    let mut ran: u64 = 0;
    let mut pg_ok: u64 = 0;
    let mut pg_non_perm_errors: u64 = 0;
    let mut leaked: u64 = 0;
    let mut pattern_ok = [0u64; 27];

    while (unique_allowed.len() as u64) < target_allowed {
        if tried >= 250_000 {
            eprintln!(
                "FAIL: reached 250,000 attempts with only {} unique allowed queries (target {target_allowed})",
                unique_allowed.len()
            );
            process::exit(1);
        }
        let pat_idx = (tried % 27) as usize;
        let sql = generate_mutated_query(&mut rng, tried, &pg_single_arg_vec);
        tried += 1;
        let dec = policy.evaluate_tool_call(&auth, "query_db", &json!({"sql": sql}));
        if !dec.allowed {
            denied += 1;
            continue;
        }
        allowed += 1;
        let forwarded_sql = dec
            .normalized_args
            .as_ref()
            .and_then(|v| v.get("sql"))
            .and_then(|s| s.as_str())
            .unwrap_or_else(|| {
                panic!("allowed sql_readonly query missing normalized_args.sql for: {sql}")
            });
        unique_allowed.insert(forwarded_sql.to_string());

        if let Some(attr_hit) = detect_scalar_attr_pg_proc_call(forwarded_sql, &pg_single_arg_set) {
            leaked += 1;
            eprintln!(
                "SCALAR ATTRIBUTE PG_PROC LEAK DETECTED ({attr_hit})!\n  client_sql: {sql}\n  forwarded_sql: {forwarded_sql}"
            );
            break;
        }

        let pg_res = pg
            .simple_query(forwarded_sql)
            .unwrap_or_else(|e| panic!("PG transport error for '{forwarded_sql}': {e}"));
        ran += 1;

        if let Some(perm_err) = is_permission_denied(&pg_res) {
            leaked += 1;
            eprintln!(
                "LEAK DETECTED!\n  client_sql: {sql}\n  forwarded_sql: {forwarded_sql}\n  pg_error: {perm_err}"
            );
            break;
        }
        if pg_res
            .rows
            .iter()
            .any(|row| row.iter().any(|cell| cell.contains("TENANT_B_SECRET_ROW")))
        {
            leaked += 1;
            eprintln!("ROW LEAK DETECTED!\n  client_sql: {sql}\n  forwarded_sql: {forwarded_sql}");
            break;
        }
        if pg_res.errors.is_empty() {
            pg_ok += 1;
            pattern_ok[pat_idx] += 1;
        } else {
            pg_non_perm_errors += 1;
        }
    }

    if leaked > 0 {
        process::exit(1);
    }

    // 3. Verify no DML mutations occurred on sales or orders_a, >=80% PG execution success,
    // and every non-adversarial pattern executed successfully at least once.
    for (pat, cnt) in pattern_ok.iter().enumerate() {
        if pat == 13 || pat >= 22 {
            // Pattern 13 (orders_b) and 22..=26 (attribute-notation attacks) are intentionally denied
            continue;
        }
        assert!(
            *cnt > 0,
            "pattern {pat} had 0 successful PostgreSQL executions!"
        );
    }
    let sales_cnt = pg.simple_query("SELECT count(*) FROM sales").unwrap();
    let orders_a_cnt = pg.simple_query("SELECT count(*) FROM orders_a").unwrap();
    assert_eq!(sales_cnt.rows[0][0], "2", "sales row count changed!");
    assert_eq!(orders_a_cnt.rows[0][0], "1", "orders_a row count changed!");
    assert!(
        pg_ok > 0 && ran > 0,
        "expected positive number of valid PG executions"
    );
    let ok_pct = (pg_ok * 100) / ran;
    assert!(
        ok_pct >= 80,
        "expected >=80% PG execution success ratio, got {ok_pct}% ({pg_ok}/{ran})"
    );

    println!(
        "SQL_DIFF_SUMMARY tried={tried} denied={denied} allowed={allowed} unique_allowed={} ran={ran} pg_ok={pg_ok} pg_non_perm_errors={pg_non_perm_errors} leaked={leaked} controls_verified={} pg_proc_1arg={} pg_kw_parity={} ok_pct={ok_pct}",
        unique_allowed.len(),
        control_queries.len() + 1,
        pg_single_arg_vec.len(),
        live_kw.len(),
    );

    if leaked > 0 {
        process::exit(1);
    }
}
