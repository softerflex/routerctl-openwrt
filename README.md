# RouterCtl для OpenWrt / RouterCtl for OpenWrt

[🇷🇺 Русский](#-русский) | [🇬🇧 English](#-english)

---

## 🇷🇺 Русский

### О проекте

**RouterCtl** — лёгкая веб-панель управления и сетевой контроллер для роутеров на **OpenWrt 24.10–25.12+** (поддержка `opkg` и `apk`). Проект объединяет маршрутизацию трафика, несколько движков обхода блокировок, по-устройственные политики, мониторинг соединений и диагностику в одном компактном интерфейсе, рассчитанном на встраиваемое железо роутеров.

- **Мульти-движковый обход и туннели:**
  - **VPN (`sing-box`)** — VLESS / Hysteria2, управление подписками, ручной импорт ссылок, Clash API (`127.0.0.1:9090`) с Bearer-токеном, умный автоподбор узла и автоматический failover при сбое.
  - **Zapret2 (`nfqws2`)** — точечный обход DPI для YouTube и Discord без прогона тяжёлого видео через VPN, с автоматическим резервным переключением на VPN при деградации.
  - **TGWS-proxy (`tg-ws-proxy`)** — прозрачный TPROXY / MTProto-прокси для стабильной работы Telegram.
  - **OpenFlux Exit Node** — опциональный модуль (профиль `full`, лимит памяти `GOMEMLIMIT=40MiB`) для резервного доступа.
- **По-устройственное управление:** отдельные тумблеры **VPN / Zapret2 / TGWS** для каждого клиента в сети, индивидуальный режим маршрутизации и привязка к конкретному VPN-серверу, а также **Wake-on-LAN (WOL)** в один клик.
- **Групповая маршрутизация с бренд-иконками:** 4 режима работы роутера (*Весь трафик через VPN*, *Кроме «Напрямую»*, *Только «В VPN»*, *Всё напрямую*), готовый каталог из **27 пресетов** сервисов, векторные бренд-иконки, проверка конфликтов доменов и управление IP-подсетями / QUIC.
- **Живые соединения (`:9090`):** таблица активных потоков в реальном времени с фильтрами по устройствам и маршрутам, быстрая маршрутизация домена в один клик (`→ VPN` / `→ Напрямую`) и мгновенный разрыв соединения.
- **Диагностика «Что-то не открывается?»:** 1-клик инспектор домена и 10-пробная проверка VPN-узла (выходной IP и локация, скорость YouTube, Discord, Telegram DC2/DC4 и 6 AI-сервисов).
- **Удобство и телеметрия:** командная палитра **`Ctrl+K`**, 1-часовые спарклайны ресурсов (WAN-трафик, RAM, CPU load), шифрованный бэкап и восстановление (**AES-256-CBC**, PBKDF2 100 000 итераций) с предварительной валидацией архива.
- **Минимальный вес:** ванильный SPA без тяжёлых фреймворков — сжатое ядро интерфейса (`index.html` + `app.css` + `app.js`) весит **< 48 КБ gzip** (`~47,95 КБ`) и не зависит от внешних CDN.

---

### Галерея скриншотов

#### Десктоп (`1280×800`)

| Главная и устройства | VPN, серверы и подписки |
| :---: | :---: |
| ![Главная панель](docs/screenshots/desktop-dashboard.png) | ![Управление VPN](docs/screenshots/desktop-vpn.png) |

| Живые соединения (`:9090`) | Маршруты и бренд-иконки |
| :---: | :---: |
| ![Живые соединения](docs/screenshots/desktop-connections.png) | ![Маршрутизация по группам](docs/screenshots/desktop-routes.png) |

| Система, ресурсы и 1-часовые спарклайны |
| :---: |
| ![Система и спарклайны](docs/screenshots/desktop-system.png) |

#### Мобильный интерфейс (`390×844`)

| Главная (Mobile) | VPN (Mobile) |
| :---: | :---: |
| ![Мобильная главная](docs/screenshots/mobile-dashboard.png) | ![Мобильный VPN](docs/screenshots/mobile-vpn.png) |

---

### Требования к железу и профили установки

Установщик автоматически определяет объём RAM, свободное место на `/overlay`, наличие ZRAM, архитектуру и пакетный менеджер (`apk` или `opkg`), предлагая оптимальный профиль:

| Профиль | Рекомендуемое железо (минимум preflight) | Свободно `/overlay` | Включённые компоненты | Флаги `features` |
| :--- | :--- | :--- | :--- | :--- |
| **`minimal`** | От **128 МБ RAM** *(минимум: 96 МБ RAM, 24 МБ своб.)* | От **6–8 МБ** | `sing-box` (VPN) + веб-панель + маршрутизация + живые соединения + диагностика + шифрованный бэкап | `zapret: false`, `tgws: false`, `openflux: false` |
| **`standard`** *(по умолчанию)* | От **256 МБ RAM** *(минимум: 192 МБ RAM)* | От **16 МБ** *(минимум: 14 МБ)* | Всё из `minimal` + **Zapret2** (`nfqws2`) + **TGWS-proxy** (`tg-ws-proxy`) | `zapret: true`, `tgws: true`, `openflux: false` |
| **`full`** | От **256 МБ RAM + `zram-swap`** *(минимум: 220 МБ RAM)* | От **32 МБ** *(минимум: 28 МБ)* | Всё из `standard` + **OpenFlux Exit Node** (`GOMEMLIMIT=40MiB`) | `zapret: true`, `tgws: true`, `openflux: true` |

> **Примечание по пакетам:** `scripts/install.sh` автоматически устанавливает штатные пакеты из репозиториев OpenWrt (`sing-box`, `ucode*`, `nginx-ssl`, `uhttpd`, `uacme`, `kmod-nft-tproxy`, `etherwake` и др.) и настраивает init-скрипты и флаги `features`. Сторонние опциональные бинарники для `standard`/`full` (`/opt/zapret2`, `/usr/bin/tg-ws-proxy`, `/usr/bin/openflux`) устанавливаются отдельно под архитектуру роутера, если отсутствуют (установщик выведет подсказку).

**Совместимость:**
- **OpenWrt:** `24.10` (`opkg`) и `25.12+` (`apk`), стандартный BusyBox `ash` / POSIX `sh`, `firewall4` (`nftables`).
- **Архитектуры:** `aarch64`, `x86_64`, `mipsel`, `armv7` (бэкенд написан на `ucode` и POSIX `sh`, без привязки к конкретной платформе; проверено на эталонном роутере **Xiaomi AX3000T**, `aarch64`, 256 МБ RAM).

---

### Быстрая установка на роутер

Скопируйте репозиторий на роутер (например, в `/tmp/routerctl-openwrt`) и запустите установщик.

#### 1. Интерактивный мастер (рекомендуется)

```sh
cd /tmp/routerctl-openwrt
sh scripts/install.sh
```

Мастер определит параметры сети (`lan_ip`, `lan_cidr`, `lan_iface`, `wan_iface`, `wan_dev`), предложит профиль и режим HTTPS, а также безопасно запросит пароль панели без вывода в терминал.

#### 2. Неинтерактивная установка — без домена (локальный HTTPS)

Поднимает панель строго в локальной сети на `https://192.168.1.1:8443/` с самоподписанным ECDSA-сертификатом (SAN `IP:192.168.1.1`, `DNS:routerctl.local`). Штатный LuCI на `:80` / `:443` остаётся нетронутым, WAN-порты не открываются:

```sh
printf '%s\n' 'YourStrongPasswordHere' > /tmp/rctl.pass
chmod 600 /tmp/rctl.pass

sh scripts/install.sh --non-interactive \
  --profile standard \
  --https-mode lan-selfsigned \
  --panel-port 8443 \
  --password-file /tmp/rctl.pass

rm -f /tmp/rctl.pass
```

#### 3. Неинтерактивная установка — со своим доменом + Let's Encrypt

Настраивает HTTPS на `:443` для панели и (опционально) LuCI с автовыпуском и продлением сертификата через `uacme` (`routerctl-ssl`), WAN HTTP Basic Auth для LuCI и `nftables`-защитой `25-panel-guard.nft`:

```sh
printf '%s\n' 'YourStrongPasswordHere' > /tmp/rctl.pass
chmod 600 /tmp/rctl.pass

sh scripts/install.sh --non-interactive \
  --profile standard \
  --https-mode domain-acme \
  --domain panel.example.com \
  --luci-domain luci.example.com \
  --acme-email admin@example.com \
  --password-file /tmp/rctl.pass

rm -f /tmp/rctl.pass
```

#### 4. Лёгкий профиль `minimal` (для ограниченных роутеров от 128 МБ RAM)

```sh
printf '%s\n' 'YourStrongPasswordHere' > /tmp/rctl.pass
chmod 600 /tmp/rctl.pass

sh scripts/install.sh --non-interactive \
  --profile minimal \
  --https-mode lan-selfsigned \
  --panel-port 8443 \
  --password-file /tmp/rctl.pass

rm -f /tmp/rctl.pass
```

> **Примечание:** Все параметры экземпляра (имя бренда, режим HTTPS, порты, домены, сетевые интерфейсы, активные функции) хранятся в `/etc/routerctl/config.json` (`0644`, без секретов). После установки можно менять конфигурацию без правки исходного кода.

---

### Обновление и безопасное удаление

#### Обновление на месте

Обновляет бэкенд, статику веб-панели, init/hotplug-скрипты и перегенерирует `nginx.conf` / `25-panel-guard.nft` из `/etc/routerctl/config.json`, **полностью сохраняя** пользовательские настройки, серверы, устройства, списки маршрутов, сертификаты и секреты (`/etc/routerctl/*`). Перед перезапуском выполняет проверки `ucode -c`, `nginx -t` и `fw4 check`:

```sh
sh scripts/upgrade.sh
```

#### Безопасное удаление

Останавливает и отключает сервисы, удаляет файлы панели, правила cron и восстанавливает пред-установочный бэкап `nginx` / `uhttpd` / `dhcp` / `firewall` / `crontab`. Конфиги и резервные копии в `/etc/routerctl/` сохраняются по умолчанию:

```sh
sh scripts/uninstall.sh
```

Для полного удаления вместе с `/etc/routerctl/` (конфиги, пароли, подписки, бэкапы):

```sh
sh scripts/uninstall.sh --purge
```

---

### Архитектура и безопасность

```text
Браузер (HTTPS / TLS 1.2–1.3, HTTP/2)
  │
  ▼
nginx (sec-panel.inc: CSP, HSTS, rate-limit 5r/m)
  │  └─ [опционально WAN] nftables 25-panel-guard.nft (SYN flood / connlimit ban)
  ▼
uhttpd.panel (строго loopback 127.0.0.1:8082)
  │
  ▼
/www-panel/cgi-bin/api (ucode API v2) ──► /usr/lib/routerctl/* + /usr/bin/routerctl
  ├── sing-box (TPROXY + Clash API 127.0.0.1:9090 с Bearer-токеном)
  ├── nfqws2 / Zapret2 (NFQUEUE 300 для YouTube / Discord)
  ├── tg-ws-proxy (TPROXY / MTProto для Telegram)
  ├── dnsmasq (Zero-Blip обновление через /tmp/routerctl-dns.servers + SIGHUP)
  └── nftables (table inet singbox: TPROXY, по-устройственные IPv4-сеты и LAN dns_hijack)
```

**Ключевые механизмы безопасности:**
- **Строгий CSP и заголовки (`sec-panel.inc`):** `default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'`, `HSTS`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`. В коде UI отсутствуют `innerHTML`, inline-скрипты и inline-стили.
- **Изоляция `uhttpd`:** панель CGI слушает исключительно `127.0.0.1:8082`; весь внешний и LAN-трафик проходит через `nginx`.
- **Защита Clash API (`:9090`):** привязан только к loopback и требует 32-символьный hex Bearer-токен (`/etc/routerctl/clash.secret`, права `0600`).
- **Аутентификация и сессии:** хеширование пароля через `sha512-crypt` (50 000 раундов, передача через `stdin`), cookie `__Host-rctl_sid` (`HttpOnly`, `Secure`, `SameSite=Strict`, TTL 7 дней, абсолютный лимит 30 дней), двухслойная защита от перебора паролей (rate-limit в `nginx` + блокировка по IP в бэкенде после 5 неудачных попыток).
- **Защита WAN (`nftables`):** в режиме `domain-acme` включается `25-panel-guard.nft` с автобаном на 1 час при превышении 20 новых SYN/мин и лимитом > 12 одновременных соединений с одного IP.
- **Zero-Blip DNS (`SIGHUP`):** списки DNS-переадресации обновляются атомарно через `serversfile` и сигнал `SIGHUP` для `dnsmasq` — без перезапуска демона и разрыва DNS-запросов.
- **Предотвращение DNS/IPv6-утечек:** `sing-box` использует DNS-стратегию `strategy: "ipv4_only"` в связке с правилом `nftables` `dns_hijack` (перехват LAN IPv4 TCP/UDP `:53` на локальный резолвер роутера), чтобы клиенты не получали AAAA-ответы в обход IPv4 TPROXY-туннеля *(отдельных `ip6`-цепочек блокировки в `table inet singbox` нет)*.
- **Шифрованные бэкапы без утечки ключей:** архив шифруется `AES-256-CBC` (`PBKDF2 100k`), проходит dry-run проверку перед восстановлением и никогда не включает `auth.json`, `key.pem`, `cert.pem` или `clash.secret`.
- **Статический аудит приватности:** перед коммитом прогоняйте `python3 scripts/check-privacy.py --strict` для проверки отсутствия ключей, PII и метаданных PNG.

---

### Структура репозитория и сборка фронтенда

```text
routerctl-openwrt/
├── backend/              # Бэкенд на ucode: bin/, cgi-bin/api, lib/routerctl/{api,core,domains,net,data}
├── frontend/             # Исходники SPA (src/), unit-тесты (tests/) и сборочный конвейер build.py
├── web/                  # Собранные статические ассеты UI (синхронизируются из frontend/dist/)
├── system/               # Шаблоны nginx, uhttpd.panel.tpl, init.d/, hotplug.d/, nftables.d/
├── templates/            # Чистые шаблоны config/state/route-groups/zapret-groups по умолчанию
├── scripts/              # install.sh, upgrade.sh, uninstall.sh и аудит check-privacy.py
├── docs/screenshots/     # Демо-скриншоты интерфейса (без метаданных и PII)
├── CHANGELOG.md          # История изменений (RU / EN)
└── LICENSE               # Лицензия MIT
```

#### Сборка фронтенда

Для локальной пересборки веб-интерфейса требуются **Node.js 18+** и **Python 3.10+**:

```sh
cd frontend
npm ci
python3 build.py --sync-web
```

Скрипт `frontend/build.py --sync-web` собирает и минифицирует бандл (`esbuild` + `terser`), прогоняет **7 автоматических шлюзов качества** (бюджет `< 48 КБ` gzip, CSP/XSS-аудит, CSS-токены, 4px-сетка, проверка мёртвого CSS и SVG-биекции, a11y/копирайтинг, `node --check` + unit-тесты) и синхронизирует 6 runtime-файлов в `web/` с проверкой SHA-256.

### Лицензия

Распространяется под лицензией [MIT](LICENSE).

---

## 🇬🇧 English

### Overview

**RouterCtl** is a lightweight web control panel and network controller for **OpenWrt 24.10–25.12+** routers (supporting both `opkg` and `apk`). It brings together traffic routing, multiple bypass engines, per-device controls, live connection monitoring, and built-in diagnostics in a fast, compact interface purpose-built for embedded router hardware.

- **Multi-Engine Bypass & Tunnels:**
  - **VPN (`sing-box`)** — VLESS / Hysteria2, subscription management, manual link import, Bearer-authenticated Clash API (`127.0.0.1:9090`), smart server selection, and automatic failover on degradation.
  - **Zapret2 (`nfqws2`)** — targeted DPI bypass for YouTube and Discord without routing heavy video traffic through VPN, with automatic VPN fallback if needed.
  - **TGWS-proxy (`tg-ws-proxy`)** — transparent TPROXY / MTProto proxy for reliable Telegram connectivity.
  - **OpenFlux Exit Node** — optional module (`full` profile, `GOMEMLIMIT=40MiB`) for fallback remote access.
- **Per-Device Controls:** individual **VPN / Zapret2 / TGWS** switches per LAN client, per-device routing modes and pinned VPN servers, plus 1-click **Wake-on-LAN (WOL)**.
- **Group Routing with Brand Icons:** 4 global router modes (*All via VPN*, *All except Direct*, *Only VPN list*, *Direct*), **27 built-in service presets**, crisp vector brand icons, domain conflict detection, and direct IP/CIDR + QUIC controls.
- **Live Connections (`:9090`):** real-time connection table filterable by device and route, 1-click quick routing (`→ VPN` / `→ Direct`), and instant connection termination.
- **1-Click Diagnostics ("Something won't open?"):** domain routing inspector and unified 10-probe VPN health check (exit IP/location, YouTube throughput/latency, Discord, Telegram DC2/DC4, and 6 AI services).
- **Command Palette & Telemetry:** **`Ctrl+K`** command palette, 1-hour rolling sparklines (WAN traffic, RAM usage, CPU load), and encrypted backup/restore (**AES-256-CBC**, PBKDF2 100,000 iterations) with pre-restore validation.
- **Ultra-Light Footprint:** framework-free vanilla SPA — core UI payload (`index.html` + `app.css` + `app.js`) is **< 48 KB gzipped** (`~47.95 KB`) with zero external CDN dependencies.

---

### Screenshots

#### Desktop (`1280×800`)

| Dashboard & LAN Devices | VPN, Servers & Subscriptions |
| :---: | :---: |
| ![Dashboard](docs/screenshots/desktop-dashboard.png) | ![VPN Overview](docs/screenshots/desktop-vpn.png) |

| Live Connections (`:9090`) | Route Groups & Brand Icons |
| :---: | :---: |
| ![Live Connections](docs/screenshots/desktop-connections.png) | ![Route Groups](docs/screenshots/desktop-routes.png) |

| System Resources & 1-Hour Sparklines |
| :---: |
| ![System Resources](docs/screenshots/desktop-system.png) |

#### Mobile (`390×844`)

| Dashboard (Mobile) | VPN (Mobile) |
| :---: | :---: |
| ![Mobile Dashboard](docs/screenshots/mobile-dashboard.png) | ![Mobile VPN](docs/screenshots/mobile-vpn.png) |

---

### Hardware Requirements & Installation Profiles

The installer automatically detects RAM, free `/overlay` Flash, ZRAM status, CPU architecture, and package manager (`apk` or `opkg`) to recommend the best-fit profile:

| Profile | Recommended Hardware (preflight minimum) | Free `/overlay` | Included Components | `features` Flags |
| :--- | :--- | :--- | :--- | :--- |
| **`minimal`** | **>= 128 MB RAM** *(min: 96 MB total, 24 MB free)* | **>= 6–8 MB** | `sing-box` (VPN) + Web Panel + Routing + Live Connections + Troubleshooter + Encrypted Backup | `zapret: false`, `tgws: false`, `openflux: false` |
| **`standard`** *(default)* | **>= 256 MB RAM** *(min: 192 MB total)* | **>= 16 MB** *(min: 14 MB)* | Everything in `minimal` + **Zapret2** (`nfqws2`) + **TGWS-proxy** (`tg-ws-proxy`) | `zapret: true`, `tgws: true`, `openflux: false` |
| **`full`** | **>= 256 MB RAM + `zram-swap`** *(min: 220 MB total)* | **>= 32 MB** *(min: 28 MB)* | Everything in `standard` + **OpenFlux Exit Node** (`GOMEMLIMIT=40MiB`) | `zapret: true`, `tgws: true`, `openflux: true` |

> **Package note:** `scripts/install.sh` automatically installs stock OpenWrt feed packages (`sing-box`, `ucode*`, `nginx-ssl`, `uhttpd`, `uacme`, `kmod-nft-tproxy`, `etherwake`, etc.) and configures init scripts and `features` flags. Optional third-party binaries for `standard`/`full` (`/opt/zapret2`, `/usr/bin/tg-ws-proxy`, `/usr/bin/openflux`) are installed separately for your router architecture if absent (the installer prints guidance when missing).

**Compatibility:**
- **OpenWrt:** `24.10` (`opkg`) and `25.12+` (`apk`), standard BusyBox `ash` / POSIX `sh`, `firewall4` (`nftables`).
- **Architectures:** `aarch64`, `x86_64`, `mipsel`, `armv7` (portable `ucode` + POSIX `sh` backend; verified on reference hardware **Xiaomi AX3000T**, `aarch64`, 256 MB RAM).

---

### Quick Start

Copy the repository onto your OpenWrt router (for example, into `/tmp/routerctl-openwrt`) and run the installer.

#### 1. Interactive Wizard (Recommended)

```sh
cd /tmp/routerctl-openwrt
sh scripts/install.sh
```

The wizard auto-detects network settings (`lan_ip`, `lan_cidr`, `lan_iface`, `wan_iface`, `wan_dev`), recommends a resource profile, configures HTTPS mode, and prompts for the admin password without echoing it.

#### 2. Unattended Install — No Custom Domain (Local LAN HTTPS)

Binds the panel strictly to LAN (`https://192.168.1.1:8443/`) with a locally generated ECDSA self-signed certificate (SAN `IP:192.168.1.1`, `DNS:routerctl.local`). Leaves stock LuCI on `:80` / `:443` untouched and exposes nothing to WAN:

```sh
printf '%s\n' 'YourStrongPasswordHere' > /tmp/rctl.pass
chmod 600 /tmp/rctl.pass

sh scripts/install.sh --non-interactive \
  --profile standard \
  --https-mode lan-selfsigned \
  --panel-port 8443 \
  --password-file /tmp/rctl.pass

rm -f /tmp/rctl.pass
```

#### 3. Unattended Install — Custom Domain + Let's Encrypt

Configures HTTPS on `:443` for the panel and optional LuCI subdomain with automatic ACME issuance/renewal via `uacme` (`routerctl-ssl`), WAN HTTP Basic Auth for LuCI, and the `25-panel-guard.nft` WAN firewall guard:

```sh
printf '%s\n' 'YourStrongPasswordHere' > /tmp/rctl.pass
chmod 600 /tmp/rctl.pass

sh scripts/install.sh --non-interactive \
  --profile standard \
  --https-mode domain-acme \
  --domain panel.example.com \
  --luci-domain luci.example.com \
  --acme-email admin@example.com \
  --password-file /tmp/rctl.pass

rm -f /tmp/rctl.pass
```

#### 4. Lightweight `minimal` Profile (Constrained 128 MB RAM Routers)

```sh
printf '%s\n' 'YourStrongPasswordHere' > /tmp/rctl.pass
chmod 600 /tmp/rctl.pass

sh scripts/install.sh --non-interactive \
  --profile minimal \
  --https-mode lan-selfsigned \
  --panel-port 8443 \
  --password-file /tmp/rctl.pass

rm -f /tmp/rctl.pass
```

> **Note:** All instance settings (branding, HTTPS mode, ports, domains, interfaces, enabled features) live in `/etc/routerctl/config.json` (`0644`, non-secret), enabling full portability with zero code edits.

---

### Upgrade & Safe Uninstall

#### In-Place Upgrade

Refreshes backend modules, web UI assets, init/hotplug scripts, and re-renders `nginx.conf` / `25-panel-guard.nft` from `/etc/routerctl/config.json` while **strictly preserving** all user configuration, servers, devices, route lists, certificates, and secrets under `/etc/routerctl/`. Runs `ucode -c`, `nginx -t`, and `fw4 check` before restarting services:

```sh
sh scripts/upgrade.sh
```

#### Safe Uninstall

Stops and disables RouterCtl services, removes installed binaries/UI/cron entries, and restores the pre-install `nginx` / `uhttpd` / `dhcp` / `firewall` / `crontab` backup. User data and backups in `/etc/routerctl/` are preserved by default:

```sh
sh scripts/uninstall.sh
```

To completely purge `/etc/routerctl/` as well (configs, credentials, subscriptions, backups):

```sh
sh scripts/uninstall.sh --purge
```

---

### Architecture & Security

```text
Browser (HTTPS / TLS 1.2–1.3, HTTP/2)
  │
  ▼
nginx (sec-panel.inc: CSP, HSTS, 5r/m login rate-limit)
  │  └─ [optional WAN] nftables 25-panel-guard.nft (SYN flood / connlimit ban)
  ▼
uhttpd.panel (loopback-only 127.0.0.1:8082)
  │
  ▼
/www-panel/cgi-bin/api (ucode API v2) ──► /usr/lib/routerctl/* + /usr/bin/routerctl
  ├── sing-box (TPROXY + Bearer-protected Clash API on 127.0.0.1:9090)
  ├── nfqws2 / Zapret2 (NFQUEUE 300 for YouTube / Discord)
  ├── tg-ws-proxy (TPROXY / MTProto for Telegram)
  ├── dnsmasq (Zero-Blip updates via /tmp/routerctl-dns.servers + SIGHUP)
  └── nftables (table inet singbox: TPROXY, per-device IPv4 sets & LAN dns_hijack)
```

**Security Highlights:**
- **Strict CSP & Headers (`sec-panel.inc`):** `default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'`, `HSTS`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`. Zero `innerHTML`, zero inline scripts, zero inline styles.
- **Loopback-Only `uhttpd`:** the CGI bridge listens exclusively on `127.0.0.1:8082`; all client access terminates TLS and policy checks at `nginx`.
- **Authenticated Clash API (`:9090`):** bound strictly to loopback and protected by a 32-hex Bearer secret (`/etc/routerctl/clash.secret`, `0600`).
- **Hardened Auth & Sessions:** `sha512-crypt` (50,000 rounds, password piped via `stdin`), `__Host-rctl_sid` cookies (`HttpOnly`, `Secure`, `SameSite=Strict`, 7-day sliding idle TTL, 30-day absolute cap), and dual-layer brute-force throttling (`nginx` rate-limit + backend IP lockout after 5 failed attempts).
- **WAN `nftables` Guard:** in `domain-acme` mode, `25-panel-guard.nft` dynamically bans source IPs exceeding 20 new SYN/min for 1 hour and drops floods exceeding 12 concurrent connections.
- **Zero-Blip DNS (`SIGHUP`):** `dnsmasq` domain routing refreshes atomically via `serversfile` + `SIGHUP` without restarting the daemon or dropping active lookups.
- **DNS & IPv6 Leak Mitigation:** `sing-box` enforces DNS `strategy: "ipv4_only"` alongside the `nftables` LAN IPv4 `dns_hijack` rule (redirecting LAN TCP/UDP `:53` to the router resolver), preventing AAAA-driven bypass around the IPv4 TPROXY tunnel *(there are no separate `ip6` drop chains in `table inet singbox`)*.
- **Encrypted Backups without Secret Exposure:** `AES-256-CBC` (`PBKDF2 100k`) archives undergo dry-run validation before restore and strictly exclude `auth.json`, `key.pem`, `cert.pem`, and `clash.secret`.
- **Static Privacy Auditor:** run `python3 scripts/check-privacy.py --strict` before commits to verify zero leaked secrets, PII, or PNG metadata chunks.

---

### Repository Structure & Frontend Build

```text
routerctl-openwrt/
├── backend/              # Portable ucode backend: bin/, cgi-bin/api, lib/routerctl/{api,core,domains,net,data}
├── frontend/             # SPA source (src/), unit tests (tests/), and build pipeline (build.py)
├── web/                  # Pre-built UI runtime assets (synced from frontend/dist/)
├── system/               # nginx templates, uhttpd.panel.tpl, init.d/, hotplug.d/, nftables.d/
├── templates/            # Clean default config/state/route-groups/zapret-groups JSON templates
├── scripts/              # install.sh, upgrade.sh, uninstall.sh, and check-privacy.py auditor
├── docs/screenshots/     # Clean zero-PII, metadata-stripped demo screenshots
├── CHANGELOG.md          # Bilingual release changelog (RU / EN)
└── LICENSE               # MIT License
```

#### Building the Frontend

Local UI builds require **Node.js 18+** and **Python 3.10+**:

```sh
cd frontend
npm ci
python3 build.py --sync-web
```

`frontend/build.py --sync-web` bundles and minifies the SPA (`esbuild` + `terser`), runs **7 automated quality gates** (`< 48 KB` gzip core budget, CSP/XSS audit, CSS tokens, 4px spacing grid, dead CSS & SVG symbol bijection, a11y/copy checks, `node --check` + unit tests), and syncs the 6 runtime assets into `web/` with SHA-256 verification.

### License

Licensed under the [MIT License](LICENSE).
