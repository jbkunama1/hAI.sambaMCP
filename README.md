<div align="center">

# 📂 hAI.sambaMCP

**Samba-/SMB-Freigaben für KI-Agenten – per MCP, mit Aliasen und Admin-Seite** 🤖🗄️

[![Build and publish Docker image](https://github.com/jbkunama1/hAI.sambaMCP/actions/workflows/docker-image.yml/badge.svg)](https://github.com/jbkunama1/hAI.sambaMCP/actions/workflows/docker-image.yml)
[![Smoke test](https://github.com/jbkunama1/hAI.sambaMCP/actions/workflows/smoke-test.yml/badge.svg)](https://github.com/jbkunama1/hAI.sambaMCP/actions/workflows/smoke-test.yml)
[![TruffleHog](https://github.com/jbkunama1/hAI.sambaMCP/actions/workflows/trufflehog.yml/badge.svg)](https://github.com/jbkunama1/hAI.sambaMCP/actions/workflows/trufflehog.yml)
<br>
[![MCP](https://img.shields.io/badge/MCP-streamable%20HTTP-8A2BE2?logo=anthropic&logoColor=white)](https://modelcontextprotocol.io)
[![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)](https://www.python.org)
[![SMB](https://img.shields.io/badge/SMB-2%20%2F%203-FF6F00?logo=files&logoColor=white)](https://github.com/jborean93/smbprotocol)
[![Docker](https://img.shields.io/badge/ghcr.io-hai.sambamcp-2496ED?logo=docker&logoColor=white)](https://github.com/jbkunama1/hAI.sambaMCP/pkgs/container/hai.sambamcp)
[![Portainer](https://img.shields.io/badge/Portainer-Stack-13BEF9?logo=portainer&logoColor=white)](docker-compose.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

<img src="docs/architecture.svg" alt="Architektur hAI.sambaMCP" width="100%">

</div>

---

## ✨ Was ist das?

Ein MCP-Server nach dem Muster von **hAI.PortainerMCP**: Du legst für jede Samba-Freigabe einen **Alias** an (`nas`, `schule`, `backup` …), und dein Agent arbeitet nur noch mit diesem Namen – Server, Benutzer und Passwort bleiben im Container.

- 🔐 **Bearer-Key** schützt `/mcp` – ohne Key startet der Server gar nicht
- 🗂️ **Bis zu 30 Aliase**, gespeichert in `data/samba_aliases.json` (chmod 600, Volume)
- 🖥️ **Admin-Webseite** (Glas-Design) zum Anlegen, Bearbeiten, Testen und Löschen
- 📦 **Import / Export** im Dashboard: JSON-Download mit oder ohne Passwörter, Import als Zusammenführen oder Ersetzen
- 👁️ **Read-only-Aliase** – Schreib-Tools werden dann abgelehnt
- 🛡️ Pfadschutz (`..` verboten), Löschschutz für das Share-Root, Lese-Limit
- 🐳 **GitHub Actions → GHCR → Portainer**, Netzwerk `highfishNetwork`

## 🧰 MCP-Tools

| Tool | Beschreibung |
|---|---|
| 📋 `samba_alias_list` | Alle Aliase (ohne Passwörter) |
| ➕ `samba_alias_add` | Alias anlegen (server, share, username, password, domain, port, readonly) |
| ✏️ `samba_alias_update` | Alias ändern (leere Felder bleiben) |
| 🗑️ `samba_alias_remove` | Alias löschen |
| 📤 `samba_alias_export` | Aliase als JSON exportieren (Passwörter optional) |
| 📥 `samba_alias_import` | Aliase aus JSON importieren (`merge` oder `replace`) |
| 🩺 `samba_test` | Verbindung + Login prüfen, Latenz |
| 📁 `samba_list` | Verzeichnis auflisten (optional Glob-Filter) |
| 🌳 `samba_tree` | Rekursive Übersicht bis `max_depth` |
| 🔎 `samba_find` | Dateien rekursiv per Muster suchen (`*.pdf`) |
| ℹ️ `samba_stat` | Größe, Typ, Zeitstempel |
| 📖 `samba_read` | Datei lesen (Text oder `base64`) |
| 💾 `samba_write` | Datei schreiben (Text oder `base64`) |
| ➕ `samba_append` | An Datei anhängen |
| 📂 `samba_mkdir` | Ordner anlegen (wie `mkdir -p`) |
| ❌ `samba_delete` | Datei/Ordner löschen (`recursive=true` für volle Ordner) |
| 🔀 `samba_move` | Umbenennen/Verschieben im selben Share |
| 📑 `samba_copy` | Kopieren – auch zwischen zwei Aliasen/Servern |

Pfade sind immer relativ zum Share-Root, Trenner `/`.

## 🚀 Deployment (Portainer, z. B. ssh10)

1. Portainer → **Stacks → Add stack → Repository** oder `docker-compose.yml` einfügen.
2. Umgebungsvariablen setzen:

| Variable | Pflicht | Standard | Zweck |
|---|---|---|---|
| `SAMBA_MCP_API_KEY` | ✅ | – | Bearer-Token für `/mcp` (`openssl rand -hex 32`) |
| `SAMBA_ADMIN_PASSWORD` | ✅ | – | Passwort der Admin-Seite |
| `SAMBA_MCP_PORT` | – | `8040` | MCP-Port |
| `SAMBA_ADMIN_PORT` | – | `8041` | Admin-Port |
| `SAMBA_MAX_READ_BYTES` | – | `5242880` | Max. Bytes pro `samba_read` |

3. Deploy – die Aliase liegen auf dem Host unter `/opt/samba-mcp/data`.
4. `http://<host>:8041` öffnen, einloggen, Aliase anlegen, **Test** klicken. ✅

> 💡 Voraussetzung: Das Docker-Netz `highfishNetwork` existiert (`docker network create highfishNetwork`) und der Host erreicht die Samba-Server auf Port 445.

## 📦 Import / Export

Im Admin-Dashboard (Karte **Import / Export**) oder per MCP-Tool:

| Aktion | Dashboard | MCP-Tool | Admin-API |
|---|---|---|---|
| 📤 Export ohne Passwörter | „ohne Passwörter“ → ⬇️ | `samba_alias_export()` | `GET /api/export?passwords=0` |
| 🔐 Export mit Passwörtern (Backup) | „mit Passwörtern“ → ⬇️ | `samba_alias_export(include_passwords=true)` | `GET /api/export?passwords=1` |
| ➕ Import zusammenführen | Modus „Zusammenführen“ | `samba_alias_import(data, mode="merge")` | `POST /api/import?mode=merge` |
| ♻️ Import ersetzen | Modus „Alle ersetzen“ | `samba_alias_import(data, mode="replace")` | `POST /api/import?mode=replace` |

- **merge:** neue Aliase werden ergänzt, bestehende aktualisiert, alle anderen bleiben. Ein leeres Passwort in der Datei behält das gespeicherte.
- **replace:** alle Aliase werden durch den Dateiinhalt ersetzt (Dashboard fragt nach).
- Einträge ohne `server`/`share` oder mit ungültigem Namen werden übersprungen und gemeldet.
- ⚠️ Exporte **mit** Passwörtern nie ins Repo legen.

Format (akzeptiert wird auch nur das innere `aliases`-Objekt):

```json
{
  "format": "hai.sambamcp/aliases",
  "version": 1,
  "aliases": {
    "nas22": { "server": "192.168.178.22", "share": "highfishNAS22", "username": "", "password": "", "domain": "", "port": 445, "readonly": false }
  }
}
```

## 🔌 MCP-Client anbinden

```json
{
  "mcpServers": {
    "samba": {
      "type": "http",
      "url": "http://<ssh10-ip>:8040/mcp",
      "headers": { "Authorization": "Bearer <SAMBA_MCP_API_KEY>" }
    }
  }
}
```

**Crush** (`crush.json`):

```json
{
  "mcp": {
    "samba": {
      "type": "http",
      "url": "http://<ssh10-ip>:8040/mcp",
      "headers": { "Authorization": "Bearer <SAMBA_MCP_API_KEY>" }
    }
  }
}
```

## 🩺 Health & Troubleshooting

| Problem | Lösung |
|---|---|
| `401 unauthorized` | Header `Authorization: Bearer …` prüfen |
| `STATUS_LOGON_FAILURE` | Benutzer/Passwort/Domain im Alias prüfen |
| Timeout | Firewall/Port 445, Server-IP aus dem Container erreichbar? |
| `alias … is readonly` | Alias auf „Lesen + Schreiben“ stellen |
| Admin-Seite 503 | `SAMBA_ADMIN_PASSWORD` fehlt |
| Import meldet „übersprungen“ | `server` und `share` pro Eintrag prüfen, Alias-Name nur `A-Z a-z 0-9 _ -` |
| Import-/Export-Karte fehlt | Stack in Portainer mit „Re-pull image“ neu deployen |

`GET /health` auf Port 8040 und 8041 ist ohne Auth erreichbar (Docker-Healthcheck).

## 🔒 Sicherheit

- Keine Secrets im Repo – `.env` und `data/samba_aliases.json` sind in `.gitignore`.
- TruffleHog scannt jeden Push.
- Ports nur im LAN freigeben bzw. über Cloudflare Tunnel mit Zugriffsschutz.

## 📄 Lizenz

[MIT](LICENSE) © 2026 jbkunama1 · gebaut mit 💙 für das hAI-Homelab
