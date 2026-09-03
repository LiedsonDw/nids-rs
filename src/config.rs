//! Carregamento de configuração a partir de `config.toml`, com fallback
//! para valores padrão quando o arquivo não existe ou está incompleto.

use serde::Deserialize;
use std::collections::HashSet;
use std::net::IpAddr;
use std::time::Duration;

#[derive(Debug, Deserialize)]
struct RawConfig {
    interface: Option<String>,
    window_secs: Option<u64>,
    tcp_port_scan_threshold: Option<usize>,
    udp_port_scan_threshold: Option<usize>,
    brute_force_threshold: Option<usize>,
    sensitive_ports: Option<Vec<u16>>,
    allowlist: Option<Vec<String>>,
    log_file: Option<String>,
    db_path: Option<String>,
    web_port: Option<u16>,
    flood_window_secs: Option<u64>,
    syn_flood_threshold: Option<usize>,
    udp_flood_threshold: Option<usize>,
    http_flood_threshold: Option<usize>,
    ddos_min_sources: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub interface: Option<String>,
    pub window: Duration,
    pub tcp_port_scan_threshold: usize,
    pub udp_port_scan_threshold: usize,
    pub brute_force_threshold: usize,
    pub sensitive_ports: Vec<u16>,
    pub allowlist: HashSet<IpAddr>,
    pub log_file: String,
    pub db_path: String,
    pub web_port: u16,

    /// Janela curta usada para detecção volumétrica (flood/DDoS) — bem
    /// menor que `window`, porque flood se manifesta em segundos, não em
    /// dezenas de segundos como um scan de portas.
    pub flood_window: Duration,
    /// Nº de pacotes SYN contra a MESMA porta na janela de flood para
    /// disparar alerta de SYN flood.
    pub syn_flood_threshold: usize,
    /// Nº de pacotes UDP contra a MESMA porta na janela de flood para
    /// disparar alerta de UDP flood.
    pub udp_flood_threshold: usize,
    /// Igual ao syn_flood_threshold, mas específico pras portas 80/443
    /// (tráfego web legítimo tende a ser mais volumoso, então o threshold
    /// é maior para reduzir falso positivo).
    pub http_flood_threshold: usize,
    /// Nº mínimo de IPs de origem distintos batendo na mesma porta, dentro
    /// da janela de flood, para classificar como DDoS (em vez de flood de
    /// origem única/spoofada).
    pub ddos_min_sources: usize,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            interface: None,
            window: Duration::from_secs(10),
            tcp_port_scan_threshold: 15,
            udp_port_scan_threshold: 10,
            brute_force_threshold: 8,
            sensitive_ports: vec![22, 21, 23, 3389, 445],
            allowlist: HashSet::new(),
            log_file: "alerts.log".to_string(),
            db_path: "nids.db".to_string(),
            web_port: 8080,

            flood_window: Duration::from_secs(2),
            syn_flood_threshold: 200,   // ~100 pacotes/s
            udp_flood_threshold: 200,   // ~100 pacotes/s
            http_flood_threshold: 400,  // ~200 pacotes/s (tráfego web normal é mais volumoso)
            ddos_min_sources: 20,
        }
    }
}

/// Carrega `config.toml` do caminho informado. Se o arquivo não existir ou
/// tiver campos ausentes/incorretos, usa os valores padrão em `Config::default()`.
pub fn load_config(path: &str) -> Config {
    let mut cfg = Config::default();

    let Ok(content) = std::fs::read_to_string(path) else {
        println!("[info] '{path}' não encontrado, usando configuração padrão.");
        return cfg;
    };

    let raw: RawConfig = match toml::from_str(&content) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("[aviso] erro ao ler '{path}' ({e}), usando configuração padrão.");
            return cfg;
        }
    };

    cfg.interface = raw.interface.filter(|s| !s.is_empty());
    if let Some(secs) = raw.window_secs {
        cfg.window = Duration::from_secs(secs);
    }
    if let Some(v) = raw.tcp_port_scan_threshold {
        cfg.tcp_port_scan_threshold = v;
    }
    if let Some(v) = raw.udp_port_scan_threshold {
        cfg.udp_port_scan_threshold = v;
    }
    if let Some(v) = raw.brute_force_threshold {
        cfg.brute_force_threshold = v;
    }
    if let Some(v) = raw.sensitive_ports {
        if !v.is_empty() {
            cfg.sensitive_ports = v;
        }
    }
    if let Some(v) = raw.allowlist {
        cfg.allowlist = v.iter().filter_map(|s| s.parse::<IpAddr>().ok()).collect();
    }
    if let Some(v) = raw.log_file {
        cfg.log_file = v;
    }
    if let Some(v) = raw.db_path {
        cfg.db_path = v;
    }
    if let Some(v) = raw.web_port {
        cfg.web_port = v;
    }
    if let Some(secs) = raw.flood_window_secs {
        cfg.flood_window = Duration::from_secs(secs);
    }
    if let Some(v) = raw.syn_flood_threshold {
        cfg.syn_flood_threshold = v;
    }
    if let Some(v) = raw.udp_flood_threshold {
        cfg.udp_flood_threshold = v;
    }
    if let Some(v) = raw.http_flood_threshold {
        cfg.http_flood_threshold = v;
    }
    if let Some(v) = raw.ddos_min_sources {
        cfg.ddos_min_sources = v;
    }

    cfg
}
