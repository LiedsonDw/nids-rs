//! Persistência dos alertas em SQLite. Usa o feature "bundled" do rusqlite,
//! então o SQLite é compilado junto do binário — não precisa instalar nada
//! no sistema, o que facilita rodar o projeto em qualquer máquina de teste
//! ou VM durante a apresentação.

use crate::alerts::{Alert, AlertKind};
use rusqlite::{params, Connection};
use std::collections::HashMap;
use std::sync::Mutex;

pub struct Database {
    conn: Mutex<Connection>,
}

impl Database {
    /// Abre (ou cria) o arquivo de banco e garante que o schema exista.
    pub fn open(path: &str) -> rusqlite::Result<Self> {
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS alerts (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT    NOT NULL,
                kind      TEXT    NOT NULL,
                src_ip    TEXT    NOT NULL,
                detail    TEXT    NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_alerts_kind ON alerts(kind);
             CREATE INDEX IF NOT EXISTS idx_alerts_src_ip ON alerts(src_ip);",
        )?;
        Ok(Database { conn: Mutex::new(conn) })
    }

    /// Insere um alerta. Falhas de escrita são logadas mas não derrubam o
    /// processo — perder uma linha de auditoria não deve parar a captura.
    pub fn insert(&self, alert: &Alert) {
        let conn = match self.conn.lock() {
            Ok(c) => c,
            Err(_) => return,
        };
        if let Err(e) = conn.execute(
            "INSERT INTO alerts (timestamp, kind, src_ip, detail) VALUES (?1, ?2, ?3, ?4)",
            params![alert.timestamp, alert.kind.as_str(), alert.src_ip, alert.detail],
        ) {
            eprintln!("[aviso] falha ao gravar alerta no banco: {e}");
        }
    }

    /// Retorna os `limit` alertas mais recentes, do mais novo para o mais antigo.
    pub fn recent(&self, limit: usize) -> Vec<Alert> {
        let conn = match self.conn.lock() {
            Ok(c) => c,
            Err(_) => return Vec::new(),
        };
        let mut stmt = match conn.prepare(
            "SELECT timestamp, kind, src_ip, detail FROM alerts ORDER BY id DESC LIMIT ?1",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };

        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        });

        let Ok(rows) = rows else { return Vec::new() };

        rows.flatten()
            .filter_map(|(timestamp, kind_str, src_ip, detail)| {
                let kind = AlertKind::from_str(&kind_str)?;
                Some(Alert { timestamp, kind, kind_label: kind.label(), src_ip, detail })
            })
            .collect()
    }

    /// Contagem total de alertas por tipo (histórico completo, não só a janela atual).
    pub fn counts_by_kind(&self) -> HashMap<String, i64> {
        let conn = match self.conn.lock() {
            Ok(c) => c,
            Err(_) => return HashMap::new(),
        };
        let mut stmt = match conn.prepare("SELECT kind, COUNT(*) FROM alerts GROUP BY kind") {
            Ok(s) => s,
            Err(_) => return HashMap::new(),
        };
        let rows = stmt.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)));
        match rows {
            Ok(rows) => rows.flatten().collect(),
            Err(_) => HashMap::new(),
        }
    }

    /// Total de alertas já registrados (histórico completo).
    pub fn total_count(&self) -> i64 {
        let conn = match self.conn.lock() {
            Ok(c) => c,
            Err(_) => return 0,
        };
        conn.query_row("SELECT COUNT(*) FROM alerts", [], |row| row.get(0)).unwrap_or(0)
    }
}
