//! `AlertHub` é o único ponto por onde alertas passam: grava em stdout,
//! em arquivo de log e no banco SQLite. Módulos de detecção só conhecem
//! `AlertHub::raise(...)` — não sabem nada sobre banco ou arquivo.

use crate::alerts::{Alert, AlertKind};
use crate::db::Database;
use std::fs::OpenOptions;
use std::io::Write;
use std::net::IpAddr;
use std::sync::Mutex;

pub struct AlertHub {
    file: Mutex<std::fs::File>,
    db: Database,
}

impl AlertHub {
    pub fn new(log_path: &str, db: Database) -> Self {
        let file = OpenOptions::new().create(true).append(true).open(log_path).unwrap_or_else(|e| {
            eprintln!("[aviso] não foi possível abrir log '{log_path}': {e}. Usando fallback em /tmp.");
            OpenOptions::new()
                .create(true)
                .append(true)
                .open("/tmp/nids-rs-fallback.log")
                .expect("falha total ao abrir arquivo de log")
        });
        AlertHub { file: Mutex::new(file), db }
    }

    /// Registra um novo alerta: imprime no terminal, grava no log e persiste no banco.
    pub fn raise(&self, kind: AlertKind, src_ip: IpAddr, detail: String) {
        let alert = Alert::new(kind, src_ip, detail);
        let line = format!(
            "[{}] [ALERTA] [{}] {}: {}",
            alert.timestamp, alert.kind_label, alert.src_ip, alert.detail
        );
        println!("{line}");
        if let Ok(mut f) = self.file.lock() {
            let _ = writeln!(f, "{line}");
        }
        self.db.insert(&alert);
    }

    pub fn recent(&self, limit: usize) -> Vec<Alert> {
        self.db.recent(limit)
    }

    pub fn counts_by_kind(&self) -> std::collections::HashMap<String, i64> {
        self.db.counts_by_kind()
    }

    pub fn total_count(&self) -> i64 {
        self.db.total_count()
    }
}
