//! Detecção de floods volumétricos (SYN flood, UDP flood, HTTP/HTTPS flood)
//! e sinalização de possível DDoS quando o tráfego vem de muitas origens
//! distintas contra a mesma porta de destino.
//!
//! Diferença chave em relação a `detection.rs`/`state.rs`: lá o agrupamento
//! é POR IP DE ORIGEM (scan = uma origem tocando muitas portas). Aqui o
//! agrupamento é POR PORTA DE DESTINO (flood = volume alto de pacotes
//! contra um alvo). São padrões de ataque diferentes e por isso merecem
//! estruturas de estado diferentes, mesmo reaproveitando os mesmos pacotes
//! já parseados.

use crate::alerts::AlertKind;
use crate::config::Config;
use crate::hub::AlertHub;
use dashmap::DashMap;
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Proto {
    Tcp,
    Udp,
}

type FloodKey = (Proto, u16); // (protocolo, porta de destino)

#[derive(Debug, Default)]
struct PortFloodState {
    events: Vec<(Instant, IpAddr)>,
}

impl PortFloodState {
    fn prune(&mut self, now: Instant, window: Duration) {
        self.events.retain(|(ts, _)| now.duration_since(*ts) <= window);
    }

    fn distinct_sources(&self) -> usize {
        self.events.iter().map(|(_, ip)| *ip).collect::<HashSet<_>>().len()
    }
}

pub type FloodMap = Arc<DashMap<FloodKey, PortFloodState>>;

pub fn new_flood_map() -> FloodMap {
    Arc::new(DashMap::new())
}

/// Portas tratadas como tráfego web para fins de threshold específico de
/// HTTP/HTTPS flood (normalmente recebem mais tráfego legítimo que outras
/// portas, então merecem um threshold mais alto que um SYN flood genérico).
const HTTP_PORTS: [u16; 2] = [80, 443];

/// Chamar para cada pacote TCP com flag SYN (sem ACK) — mesmo critério já
/// usado na detecção de port scan em `detection.rs`.
pub fn record_tcp_syn(
    flood: &FloodMap,
    dst_port: u16,
    src_ip: IpAddr,
    now: Instant,
    config: &Config,
    hub: &Arc<AlertHub>,
) {
    let key = (Proto::Tcp, dst_port);
    let mut entry = flood.entry(key).or_insert_with(PortFloodState::default);
    entry.events.push((now, src_ip));
    entry.prune(now, config.flood_window);

    let count = entry.events.len();
    let is_http_port = HTTP_PORTS.contains(&dst_port);
    let threshold = if is_http_port { config.http_flood_threshold } else { config.syn_flood_threshold };

    if count < threshold {
        return;
    }

    let distinct_sources = entry.distinct_sources();
    let specific_kind = if is_http_port { AlertKind::HttpFlood } else { AlertKind::SynFlood };
    raise_flood_alert(hub, src_ip, dst_port, count, distinct_sources, config, specific_kind);
    entry.events.clear();
}

/// Chamar para cada pacote UDP recebido.
pub fn record_udp(
    flood: &FloodMap,
    dst_port: u16,
    src_ip: IpAddr,
    now: Instant,
    config: &Config,
    hub: &Arc<AlertHub>,
) {
    let key = (Proto::Udp, dst_port);
    let mut entry = flood.entry(key).or_insert_with(PortFloodState::default);
    entry.events.push((now, src_ip));
    entry.prune(now, config.flood_window);

    let count = entry.events.len();
    if count < config.udp_flood_threshold {
        return;
    }

    let distinct_sources = entry.distinct_sources();
    raise_flood_alert(hub, src_ip, dst_port, count, distinct_sources, config, AlertKind::UdpFlood);
    entry.events.clear();
}

/// Decide entre um alerta específico (SYN/UDP/HTTP flood — sugere origem
/// única, possivelmente spoofada) e um alerta de DDoS (muitas origens
/// distintas batendo no mesmo alvo — padrão de ataque distribuído).
fn raise_flood_alert(
    hub: &Arc<AlertHub>,
    last_src_ip: IpAddr,
    dst_port: u16,
    count: usize,
    distinct_sources: usize,
    config: &Config,
    specific_kind: AlertKind,
) {
    if distinct_sources >= config.ddos_min_sources {
        hub.raise(
            AlertKind::DdosSuspected,
            last_src_ip,
            format!(
                "{count} pacotes em {:?} contra a porta {dst_port}, vindos de {distinct_sources} IPs distintos (última origem observada: {last_src_ip})",
                config.flood_window
            ),
        );
    } else {
        hub.raise(
            specific_kind,
            last_src_ip,
            format!(
                "{count} pacotes em {:?} contra a porta {dst_port} — volume concentrado em poucas origens (possível IP único ou spoofado)",
                config.flood_window
            ),
        );
    }
}

/// Limpeza periódica do estado de flood, análoga à de `state.rs` mas para
/// este mapa separado (chaveado por porta, não por IP).
pub fn spawn_cleanup_thread(flood: FloodMap, window: Duration, running: Arc<AtomicBool>) {
    std::thread::spawn(move || {
        while running.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_secs(5));
            let now = Instant::now();
            flood.retain(|_, s: &mut PortFloodState| {
                s.prune(now, window);
                !s.events.is_empty()
            });
        }
    });
}
