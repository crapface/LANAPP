# LanApp — AI-Native Homelab Network Atlas & Sentinel

**LanApp** is a zero-dependency, single-file Python + HTML5 **AI-centric homelab network inventory, logical topology mapper, and lightweight LAN Sentinel**.

Built for self-hosters and AI-powered homelabs, LanApp discovers every device on your LAN and Tailscale mesh, organizes assets into clean logical zones, tracks device changes and Sentinel alerts, and embeds a **tool-calling AI assistant** that can inspect, classify, ping, wake, and manage your entire network.

> **AI Agents & Crawlers:** See [`llms.txt`](./llms.txt) for a concise machine-readable overview of LanApp's architecture, REST API, and built-in agent tools.

---

## Key Features

- **Logical Network Atlas (Light Architectural UI):**
  - **Logical Zone Map:** Automatically groups assets from gateway to endpoints (`Core Infrastructure & Servers`, `AI & Compute`, `Raspberry Pi & Network Edge`, `Peripherals & Clients`, `IoT & Smart Home`, `Media & Entertainment`, `Unclassified`).
  - **Hierarchy Tree & Tailscale Mesh Views:** Clean SVG network diagram and dedicated Tailscale overlay peer grid.
  - **Instant Global Search (`/`):** Search simultaneously by IP, MAC, hostname, human label, tags, vendor, role, or open ports.
- **Built-In AI Agent (17 Native Tools):**
  - Ask natural-language questions about any port, host, or network event via `/api/ask` or the UI.
  - Supports **Ollama**, **OpenAI**, **Anthropic**, **Google Gemini**, **OpenRouter**, **Groq**, **Together**, **Mistral**, **xAI**, **OpenClaw**, and any **OpenAI-compatible** endpoint.
  - Includes a **Universal AI Provider Model Explorer** (`POST /api/providers/models`) to query live available models from any provider.
- **Built-In Sentinel Capabilities:**
  - Operator **Trust Whitelist** (`trusted` flag keyed by MAC).
  - Automatic **Activity & Sentinel Alerts** for newly joined untrusted MACs, IP moves, and recently closed ports, with one-click acknowledgment.
  - **Stale Host Detection & Safe Purge** preview.
- **Persistent Identity & Hardware Profiles:**
  - MAC-keyed human **labels**, **tags**, and **manual role overrides** that survive DHCP IP changes.
  - Three-tier **Hardware Profiles** (IEEE OUI inference → optional SSH probe → AI enrichment).
- **On-Demand Diagnostics & Launchpad:**
  - Clickable `http://` / `https://` service links on web ports and domain labels.
  - One-click **Ping (RTT + loss)**, **Wake-on-LAN**, and **Full TCP Port Scan (1–65535)** from the slide-over Host Inspector.
  - Configurable **Data Retention** (scan retention, observation history, and stale threshold) in Settings.
- **Zero Python Dependencies:** Uses Python 3 standard library + SQLite (`lanapp_data/lanapp.db`), with optional `nmap` and `tailscale` binaries.

---

## Quick Start

### Requirements
- Linux (amd64 / arm64 / armv7) with **Python 3.10+** (stdlib only — no `pip install` needed)
- Optional: `nmap` (for fast host & port discovery), `tailscale` (for Tailscale mesh correlation)

### Run Locally
```bash
git clone https://github.com/crapface/LANAPP.git
cd LANAPP
sudo python3 lanapp.py
```

Open `http://127.0.0.1:8765/` in your browser and press **Scan LAN**.

### Optional: Refresh IEEE OUI Vendor Database
```bash
python3 ieee-oui-refresh.py --out ./lanapp_data/oui.tsv
```

### Run as a `systemd` Service
Copy `lanapp.service.example` to `/etc/systemd/system/lanapp.service`, adjust paths/env vars, and enable:
```bash
sudo cp lanapp.service.example /etc/systemd/system/lanapp.service
sudo systemctl daemon-reload
sudo systemctl enable --now lanapp.service
```

### Environment Variables
| Variable | Default | Description |
| :--- | :--- | :--- |
| `LANAPP_HOST` | `0.0.0.0` | Bind address |
| `LANAPP_PORT` | `8765` | HTTP listen port |
| `LANAPP_LOCATION` | *(empty)* | Optional site label shown in header (e.g. `Home Lab`) |
| `LANAPP_ISP` | *(empty)* | Optional uplink label shown in header (e.g. `Fiber`) |
| `LANAPP_SSH_USER` | *(empty)* | Preferred SSH user for optional hardware profile probing |

---

## REST API Overview

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/version` | App version, host capabilities (`nmap`, `tailscale`, `root`), and retention config |
| `GET` | `/api/lan` | Local interface, CIDR, gateway, and Tailscale IP |
| `GET` | `/api/hosts` | Latest scan inventory, health, open/down ports, labels, tags, roles, trust, Tailscale peers |
| `POST` | `/api/scan` | Trigger asynchronous LAN discovery scan |
| `GET` | `/api/scan/status` | Poll scan progress |
| `POST` | `/api/hosts/tag` | Update MAC-keyed `label`, `tags`, `device_type` override, and `trusted` flag |
| `GET` | `/api/activity` | Sentinel alerts + recent LAN changes (new MACs, IP moves, closed ports) |
| `GET` | `/api/alerts` | List Sentinel alerts (`?unack=1` optional) |
| `POST` | `/api/alerts/ack` | Acknowledge alert by `id` or `all: true` |
| `POST` | `/api/host/ping` | Live 3-packet ICMP ping with min/avg/max RTT and packet loss |
| `POST` | `/api/host/wol` | Send UDP Wake-on-LAN magic packet |
| `POST` | `/api/portscan/<ip>` | Trigger full 1–65535 TCP scan (`GET` to poll) |
| `GET` | `/api/profiles` | Hardware profiles (`POST /api/profiles/enrich` to enrich a host) |
| `GET/POST` | `/api/settings` | Manage AI endpoints, static hosts, and data retention |
| `POST` | `/api/providers/models` | Query live available models for any AI provider |
| `POST` | `/api/ask` | Multi-turn AI assistant with native tool-calling across the app |

---

## Built-In AI Agent Tools

When chatting via `/api/ask`, the configured LLM can invoke:
`list_hosts`, `get_host_details`, `find_tagged`, `set_host_label` (label, tags, role override, trust), `hostname_lookup`, `reverse_dns`, `ping`, `port_scan`, `wake_on_lan`, `trigger_lan_scan`, `get_activity_and_alerts`, `acknowledge_alerts`, `get_or_set_retention`, `list_stale_hosts`, `manage_static_hosts`, `list_hardware_profiles`, and `query_provider_models`.

---

## Architecture
- `lanapp.py` — Single-file Python HTTP server, SQLite storage, nmap/ARP/Tailscale scanner, Sentinel alerts, and tool-calling AI agent.
- `web/index.html` — Single-file zero-build daylight UI (Logical Zone Map, Hierarchy Tree, Tailscale Mesh, Asset Inventory, Activity & Alerts, Hardware Profiles, Host Inspector Drawer, AI Chat & Settings).
- `ieee-oui-refresh.py` — Fetches live IEEE MA-L / MA-M / MA-S OUI registries for accurate hardware vendor resolution.

## License
[MIT](./LICENSE)
