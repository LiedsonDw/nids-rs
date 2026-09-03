# nids-rs

NIDS (Network Intrusion Detection System) simples em Rust, projeto acadêmico
(projeto integrador), focado em detectar:

1. **Port scans TCP e UDP** — muitas portas distintas de um mesmo IP em pouco tempo (estilo `nmap -sS` / `nmap -sU`).
2. **Scans furtivos** — flags TCP incomuns usadas para evasão: NULL scan, FIN scan, XMAS scan.
3. **Brute force (aproximado)** — muitas tentativas de conexão à mesma porta sensível
   (22, 21, 23, 3389, 445) vindas do mesmo IP.
4. **SYN flood** — volume alto de pacotes SYN contra a mesma porta.
5. **UDP flood** — volume alto de pacotes UDP contra a mesma porta.
6. **HTTP/HTTPS flood** — mesma lógica de SYN flood, mas com threshold próprio para as portas 80/443.
7. **DDoS suspeito** — quando o volume acima vem de muitos IPs de origem distintos contra o mesmo alvo, em vez de uma única origem.

Alertas são persistidos em **SQLite** e exibidos em tempo real num
**dashboard web embutido** — sem precisar instalar banco de dados, Grafana,
ou qualquer serviço externo.

## Estrutura do projeto

```
nids-rs/
├── Cargo.toml
├── config.toml          # configuração (thresholds, portas, banco, etc.)
└── src/
    ├── main.rs           # orquestração: abre interface, banco, threads
    ├── config.rs         # carregamento de config.toml
    ├── state.rs           # estado POR IP (scan/brute force — janela deslizante)
    ├── flood.rs            # estado POR PORTA DE DESTINO (flood/DDoS)
    ├── detection.rs          # parsing de pacotes + chama state.rs e flood.rs
    ├── alerts.rs               # tipos: AlertKind, Alert
    ├── hub.rs                   # ponto central de emissão de alertas (stdout+arquivo+banco)
    ├── db.rs                     # persistência em SQLite
    └── web.rs                     # dashboard HTTP embutido (tiny_http)
```

A ideia da separação: `detection.rs` não sabe nada sobre banco ou HTTP —
só chama `hub.raise(...)`. `hub.rs` é o único lugar que decide o que fazer
com um alerta (logar, persistir). `web.rs` só lê do `hub` para servir JSON.
Isso deixa cada módulo testável isoladamente e fácil de explicar num
diagrama de arquitetura no relatório.

Note que `state.rs` e `flood.rs` resolvem problemas diferentes, por isso
são módulos separados: `state.rs` agrupa eventos **por IP de origem**
(scan = uma origem tocando muitas portas), enquanto `flood.rs` agrupa
eventos **por porta de destino** (flood = volume alto contra um alvo,
não importa se de uma origem só ou de muitas).

## Pré-requisitos

- Rust (via [rustup](https://rustup.rs/))
- `libpcap` instalado no sistema (para captura de pacotes):
  ```bash
  # Debian/Ubuntu
  sudo apt install libpcap-dev

  # Fedora
  sudo dnf install libpcap-devel

  # macOS
  brew install libpcap
  ```
- **Não precisa instalar SQLite** — o `rusqlite` com feature `bundled`
  compila o SQLite junto do binário.

## Compilar

```bash
cargo build --release
```

A primeira compilação demora um pouco mais por causa do SQLite bundled
sendo compilado do zero; as seguintes são incrementais e rápidas.

## Configurar

Edite `config.toml` para ajustar thresholds, portas sensíveis, allowlist,
caminho do banco (`db_path`) e porta do dashboard (`web_port`).

## Rodar

Captura de pacotes exige privilégios elevados:

```bash
sudo ./target/release/nids-rs <interface>
# exemplo:
sudo ./target/release/nids-rs eth0

# ou, com 'interface' definida em config.toml:
sudo ./target/release/nids-rs
```

Para descobrir o nome da sua interface:

```bash
ip link show      # Linux
ifconfig          # macOS/BSD
```

Os alertas aparecem no terminal, são gravados em `alerts.log` e ficam
persistidos no arquivo `nids.db` (SQLite) — que sobrevive a reinicializações
do processo, então você pode reabrir o dashboard depois e ver o histórico.

## Dashboard web

Com o `nids-rs` rodando, abra:

```
http://localhost:8080
```

A página mostra contadores por tipo de alerta (histórico total, lido do
banco) e uma tabela com os alertas mais recentes, atualizando via `fetch`
a cada 2 segundos em `/api/alerts` e `/api/stats`.

Funciona inteiramente offline (HTML/CSS/JS embutidos no binário via
`const`, sem CDN), importante pra apresentação não depender de internet.

### Inspecionar o banco manualmente

Como é SQLite puro, dá pra abrir o arquivo `nids.db` com qualquer cliente
(ex: [DB Browser for SQLite](https://sqlitebrowser.org/)) ou via linha de comando:

```bash
sqlite3 nids.db "SELECT * FROM alerts ORDER BY id DESC LIMIT 20;"
```

Isso é útil pra mostrar na banca que os dados realmente estão persistidos,
não só na tela.

### Sobre Grafana

Se quiser evoluir pra uma stack "de mercado" depois, o caminho seria expor
um endpoint `/metrics` no formato Prometheus (`metrics-exporter-prometheus`)
e apontar um Grafana pra ele — vale citar como "trabalho futuro" no
relatório. Para a apresentação em si, o dashboard embutido evita depender
de serviços externos rodando.

## Testando (sugestão para a apresentação/relatório)

De outra máquina (ou VM) na mesma rede, contra o host onde o `nids-rs` está
rodando:

```bash
# Port scan TCP SYN
nmap -sS <ip-alvo>

# Scan furtivo (NULL, FIN, XMAS)
nmap -sN <ip-alvo>
nmap -sF <ip-alvo>
nmap -sX <ip-alvo>

# Port scan UDP
nmap -sU <ip-alvo>

# Brute force simulado contra SSH (ajuste usuário/wordlist)
hydra -l root -P wordlist.txt ssh://<ip-alvo>

# SYN flood (requer root; -S = flag SYN, --flood = envio contínuo)
sudo hping3 -S -p 80 --flood <ip-alvo>

# UDP flood
sudo hping3 --udp -p 53 --flood <ip-alvo>

# HTTP flood simples (muitas requisições concorrentes contra a porta 80/443)
# ab (Apache Bench) ou hey são mais simples que hping3 pra isso:
hey -z 30s -c 200 http://<ip-alvo>/

# Simular DDoS distribuído: rodar o hping3/hey de várias VMs diferentes
# contra o mesmo alvo ao mesmo tempo — é isso que faz o alerta virar
# "DDoS suspeito" em vez de "flood" (distintas origens > ddos_min_sources).
```

⚠️ Rode esses testes só em ambiente controlado (sua própria VM/rede de
laboratório) — SYN flood e UDP flood podem derrubar serviços reais.

Capture prints do dashboard e/ou uma consulta no `nids.db` mostrando a
detecção de cada um — isso conta mais na avaliação do que qualquer feature
extra de código.

## Limitações conhecidas (próximos passos sugeridos)

- **Só IPv4.** IPv6 não é tratado.
- **Brute force é aproximado por volume de SYN**, não por autenticação real
  falha. Pra detecção precisa (ex: SSH), o ideal é também parsear
  `/var/log/auth.log` e correlacionar com o IP.
- **Scanners lentos/distribuídos** (baixo volume por IP, mas coordenados)
  não são pegos por thresholds simples por-IP — exigiria correlação entre
  múltiplos IPs.
- **Sem retenção/rotação do banco.** `nids.db` cresce indefinidamente; para
  uma demo isso não é problema, mas seria um próximo passo natural (ex:
  apagar alertas com mais de N dias).
- **IP de origem pode ser spoofado.** Em SYN flood real, o atacante quase
  sempre falsifica o IP de origem — o campo `src_ip` do alerta mostra o
  último pacote observado, não necessariamente o atacante de verdade. Isso
  é uma limitação conhecida até em ferramentas comerciais sem inspeção mais
  profunda (ex: análise de padrões de TTL, SYN cookies), vale citar
  explicitamente no relatório em vez de deixar implícito.
- **HTTP/HTTPS flood é detectado por volume, não por conteúdo.** Como o
  projeto não faz TLS termination nem inspeciona payload HTTP, não dá pra
  diferenciar "muitas requisições legítimas" de "flood de aplicação" — só
  dá pra ver volume de pacotes/conexões na porta 80/443. Um flood mais
  sofisticado (ex: Slowloris, que usa poucas conexões mas muito lentas)
  não seria pego por esse threshold volumétrico.
- **Thresholds de flood são por porta isolada.** Um ataque distribuído que
  varia a porta de destino entre pacotes (menos comum, mas existe) escapa
  da agregação atual, que é por `(protocolo, porta)`.
