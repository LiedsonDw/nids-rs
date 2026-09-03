//! Dashboard web embutido (tiny_http, sem async runtime). Serve uma página
//! HTML estática (com JS vanilla que faz polling) e dois endpoints JSON
//! lidos diretamente do banco SQLite via `AlertHub`.

use crate::hub::AlertHub;
use std::sync::Arc;

const INDEX_HTML: &str = r#"<!DOCTYPE html>
<html lang="pt-br">
<head>
<meta charset="UTF-8">
<title>nids-rs — Dashboard</title>
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body {
    font-family: -apple-system, "Segoe UI", Roboto, sans-serif;
    background: #0f1420; color: #e6e9ef; margin: 0; padding: 24px;
  }
  h1 { font-size: 1.4rem; margin: 0 0 4px; }
  .sub { color: #8a92a6; margin-bottom: 20px; font-size: 0.85rem; }
  .cards { display: flex; gap: 12px; margin-bottom: 24px; flex-wrap: wrap; }
  .card {
    background: #161c2c; border: 1px solid #232a3d; border-radius: 10px;
    padding: 14px 18px; min-width: 140px;
  }
  .card .n { font-size: 1.8rem; font-weight: 700; }
  .card .l { font-size: 0.75rem; color: #8a92a6; text-transform: uppercase; letter-spacing: 0.04em; }
  table { width: 100%; border-collapse: collapse; background: #161c2c; border-radius: 10px; overflow: hidden; }
  th, td { padding: 10px 14px; text-align: left; font-size: 0.85rem; }
  th { background: #1e2536; color: #8a92a6; font-weight: 600; text-transform: uppercase; font-size: 0.7rem; letter-spacing: 0.05em; }
  tr:not(:last-child) td { border-bottom: 1px solid #232a3d; }
  .badge { padding: 2px 8px; border-radius: 999px; font-size: 0.72rem; font-weight: 600; }
  .tcp_port_scan   { background: #2c2410; color: #f0b429; }
  .udp_port_scan   { background: #12283a; color: #4fb0e6; }
  .stealth_scan    { background: #2e1830; color: #d15fd6; }
  .brute_force     { background: #331414; color: #f4655a; }
  .syn_flood       { background: #3a1a10; color: #ff8a4c; }
  .udp_flood       { background: #10303a; color: #4cd9ff; }
  .http_flood      { background: #1a3a24; color: #4cff8f; }
  .ddos_suspected  { background: #3a1010; color: #ff4c4c; }
  .empty { color: #8a92a6; padding: 20px; text-align: center; }
  .dot { display:inline-block; width:8px; height:8px; border-radius:50%; background:#3ddc84; margin-right:6px; animation: pulse 1.5s infinite; }
  @keyframes pulse { 0%,100%{opacity:1;} 50%{opacity:.3;} }
</style>
</head>
<body>
  <h1><span class="dot"></span>nids-rs — Alertas</h1>
  <div class="sub">Dados persistidos em SQLite · atualiza a cada 2s · <span id="last-update">—</span></div>

  <div class="cards" id="cards"></div>

  <table>
    <thead>
      <tr><th>Hora</th><th>Tipo</th><th>Origem</th><th>Detalhe</th></tr>
    </thead>
    <tbody id="rows"><tr><td colspan="4" class="empty">Aguardando alertas...</td></tr></tbody>
  </table>

<script>
async function refresh() {
  try {
    const [statsRes, alertsRes] = await Promise.all([
      fetch('/api/stats'),
      fetch('/api/alerts')
    ]);
    const stats = await statsRes.json();
    const alerts = await alertsRes.json();

    const c = stats.counts_by_kind || {};
    document.getElementById('cards').innerHTML = `
      <div class="card"><div class="n">${stats.total || 0}</div><div class="l">Total (histórico)</div></div>
      <div class="card"><div class="n">${c.tcp_port_scan || 0}</div><div class="l">Port Scan TCP</div></div>
      <div class="card"><div class="n">${c.udp_port_scan || 0}</div><div class="l">Port Scan UDP</div></div>
      <div class="card"><div class="n">${c.stealth_scan || 0}</div><div class="l">Scan Furtivo</div></div>
      <div class="card"><div class="n">${c.brute_force || 0}</div><div class="l">Brute Force</div></div>
      <div class="card"><div class="n">${c.syn_flood || 0}</div><div class="l">SYN Flood</div></div>
      <div class="card"><div class="n">${c.udp_flood || 0}</div><div class="l">UDP Flood</div></div>
      <div class="card"><div class="n">${c.http_flood || 0}</div><div class="l">HTTP/HTTPS Flood</div></div>
      <div class="card"><div class="n">${c.ddos_suspected || 0}</div><div class="l">DDoS Suspeito</div></div>
    `;

    const rowsEl = document.getElementById('rows');
    if (alerts.length === 0) {
      rowsEl.innerHTML = '<tr><td colspan="4" class="empty">Aguardando alertas...</td></tr>';
    } else {
      rowsEl.innerHTML = alerts.map(a => `
        <tr>
          <td>${a.timestamp}</td>
          <td><span class="badge ${a.kind}">${a.kind_label}</span></td>
          <td>${a.src_ip}</td>
          <td>${a.detail}</td>
        </tr>
      `).join('');
    }

    document.getElementById('last-update').textContent = 'última atualização: ' + new Date().toLocaleTimeString();
  } catch (e) {
    document.getElementById('last-update').textContent = 'erro ao buscar dados: ' + e;
  }
}
refresh();
setInterval(refresh, 2000);
</script>
</body>
</html>
"#;

/// Nº de alertas recentes trazidos para a tabela do dashboard.
const RECENT_ALERTS_LIMIT: usize = 200;

pub fn run(hub: Arc<AlertHub>, port: u16) {
    let addr = format!("0.0.0.0:{port}");
    let server = match tiny_http::Server::http(&addr) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[aviso] não foi possível iniciar o dashboard web em {addr}: {e}");
            return;
        }
    };
    println!("[info] dashboard web disponível em http://localhost:{port}");

    for request in server.incoming_requests() {
        let response = match request.url() {
            "/" | "/index.html" => tiny_http::Response::from_string(INDEX_HTML).with_header(
                "Content-Type: text/html; charset=utf-8".parse::<tiny_http::Header>().unwrap(),
            ),
            "/api/alerts" => {
                let alerts = hub.recent(RECENT_ALERTS_LIMIT);
                let body = serde_json::to_string(&alerts).unwrap_or_else(|_| "[]".to_string());
                json_response(body)
            }
            "/api/stats" => {
                let counts = hub.counts_by_kind();
                let total = hub.total_count();
                let body = serde_json::json!({ "total": total, "counts_by_kind": counts }).to_string();
                json_response(body)
            }
            _ => tiny_http::Response::from_string("not found").with_status_code(404),
        };
        let _ = request.respond(response);
    }
}

fn json_response(body: String) -> tiny_http::Response<std::io::Cursor<Vec<u8>>> {
    tiny_http::Response::from_string(body)
        .with_header("Content-Type: application/json".parse::<tiny_http::Header>().unwrap())
}
