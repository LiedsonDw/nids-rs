//! nids-rs — NIDS simples em Rust (projeto acadêmico)
//!
//! Detecta port scans TCP/UDP, scans furtivos (flags TCP incomuns) e
//! possível brute force contra portas sensíveis. Alertas são persistidos
//! em SQLite e exibidos em um dashboard web embutido.
//!
//! Uso:
//!   sudo ./nids-rs <interface>
//!   sudo ./nids-rs        (usa 'interface' definida em config.toml)
//!
//! Veja README.md para configuração e instruções de teste.

mod alerts;
mod config;
mod db;
mod detection;
mod flood;
mod hub;
mod state;
mod web;

use config::load_config;
use db::Database;
use hub::AlertHub;
use pnet::datalink::{self, Channel::Ethernet, NetworkInterface};
use pnet::packet::ethernet::EthernetPacket;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

fn main() {
    let config = load_config("config.toml");

    let iface_name = std::env::args().nth(1).or_else(|| config.interface.clone()).unwrap_or_else(|| {
        eprintln!("Uso: sudo nids-rs <interface>  (ou defina 'interface' em config.toml)");
        std::process::exit(1);
    });

    let interfaces = datalink::interfaces();
    let interface = interfaces
        .into_iter()
        .find(|iface: &NetworkInterface| iface.name == iface_name)
        .unwrap_or_else(|| {
            eprintln!("Interface '{iface_name}' não encontrada.");
            std::process::exit(1);
        });

    let (mut tx_ignore, mut rx) = match datalink::channel(&interface, Default::default()) {
        Ok(Ethernet(tx, rx)) => (tx, rx),
        Ok(_) => {
            eprintln!("Tipo de canal não suportado nesta interface.");
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("Erro ao abrir a interface (rode como root/sudo?): {e}");
            std::process::exit(1);
        }
    };
    let _ = &mut tx_ignore; // não usamos envio, só captura

    let db = Database::open(&config.db_path).unwrap_or_else(|e| {
        eprintln!("Erro ao abrir banco de dados '{}': {e}", config.db_path);
        std::process::exit(1);
    });
    let hub = Arc::new(AlertHub::new(&config.log_file, db));
    let state = state::new_state_map();
    let flood_state = flood::new_flood_map();
    let running = Arc::new(AtomicBool::new(true));

    // Dashboard web numa thread separada
    {
        let hub = Arc::clone(&hub);
        let port = config.web_port;
        std::thread::spawn(move || web::run(hub, port));
    }

    // Limpeza periódica do estado de detecção (scan e flood têm janelas diferentes)
    state::spawn_cleanup_thread(Arc::clone(&state), config.window, Arc::clone(&running));
    flood::spawn_cleanup_thread(Arc::clone(&flood_state), config.flood_window, Arc::clone(&running));

    // Ctrl+C
    {
        let running = Arc::clone(&running);
        ctrlc::set_handler(move || {
            running.store(false, Ordering::Relaxed);
            println!("\nEncerrando...");
            std::process::exit(0);
        })
        .expect("erro ao registrar handler de Ctrl+C");
    }

    println!(
        "nids-rs escutando em '{iface_name}' (janela_scan={:?}, tcp_thr={}, udp_thr={}, bf_thr={}) — Ctrl+C para sair",
        config.window, config.tcp_port_scan_threshold, config.udp_port_scan_threshold, config.brute_force_threshold
    );
    println!(
        "[info] flood: janela={:?}, syn_thr={}, udp_thr={}, http_thr={}, ddos_min_ips={}",
        config.flood_window,
        config.syn_flood_threshold,
        config.udp_flood_threshold,
        config.http_flood_threshold,
        config.ddos_min_sources
    );
    println!("[info] banco: {} | log: {}", config.db_path, config.log_file);
    if !config.allowlist.is_empty() {
        println!("[info] allowlist ativa: {:?}", config.allowlist);
    }

    loop {
        match rx.next() {
            Ok(raw_packet) => {
                if let Some(eth) = EthernetPacket::new(raw_packet) {
                    detection::handle_ethernet(&eth, &state, &flood_state, &config, &hub);
                }
            }
            Err(e) => {
                eprintln!("Erro na captura: {e}");
            }
        }
    }
}
