# История изменений / Changelog

Все заметные изменения проекта фиксируются в этом файле.
All notable changes to this project are documented in this file.

Формат основан на [Keep a Changelog](https://keepachangelog.com/ru/1.1.0/), проект следует [Semantic Versioning](https://semver.org/lang/ru/).

---

## [1.0.0] — 2026-12-25

### 🇷🇺 Русский

#### Добавлено
- **Портативный бэкенд на ucode (API v2):**
  - Модульный бэкенд `/usr/lib/routerctl/` и единый CLI `/usr/bin/routerctl` + `/usr/bin/routerctl-ssl` с атомарной записью конфигураций, блокировками (`flock`) и канонической схемой `/etc/routerctl/config.json`.
  - Поддержка динамического определения `lan_ip`, `lan_cidr`, `lan_iface`, `wan_iface`, `wan_dev` через `config.json` / `ubus` без жёстко заданных адресов и MAC-адресов.
  - Интеграция движков обхода и маршрутизации: `sing-box` (VLESS / Hysteria2, Clash API с Bearer-аутентификацией, подписки, умный автоподбор и авто-фейловер), `Zapret2` (`nfqws2` для YouTube и Discord), `TGWS-proxy` (`tg-ws-proxy` для Telegram), опциональный `OpenFlux` Exit Node.
  - По-устройственное управление (тумблеры VPN / Zapret2 / TGWS, персональные режимы и серверы, Wake-on-LAN), групповая маршрутизация доменов с защитой от конфликтов, живые соединения с быстрой маршрутизацией в 1 клик и диагностика «Что-то не открывается?» (10-пробная проверка: выходной IP, YouTube, Discord, Telegram и 6 AI-сервисов).
  - Сбор 1-часовых метрик (WAN-трафик, RAM, CPU load) для спарклайнов и шифрованный бэкап/восстановление (`AES-256-CBC` + `PBKDF2 100k`) с предварительной проверкой архива.
  - Zero-Blip обновление DNS (`dnsmasq` через `serversfile` + `SIGHUP`), `sing-box` DNS `strategy: "ipv4_only"` в связке с LAN IPv4 `dns_hijack` в `nftables` (`table inet singbox`) и опциональный `25-panel-guard.nft` для WAN-режима.
- **Веб-интерфейс «Obsidian Precision» (`frontend/` → `web/`):**
  - Лёгкий ванильный SPA без тяжёлых фреймворков: сжатое ядро (`index.html` + `app.css` + `app.js`) укладывается в `< 48 КБ` gzip (`~47,95 КБ`), строгий CSP без inline-скриптов и inline-стилей.
  - 4 основных раздела («Главная», «Обход», «Маршруты», «Система»), командная палитра `Ctrl+K`, 27 готовых пресетов сервисов с векторными бренд-иконками, спарклайны ресурсов и адаптивный интерфейс для десктопа и мобильных экранов.
  - Автоматизированный сборочный конвейер `frontend/build.py --sync-web` с 7 шлюзами качества (размерный бюджет, CSP/XSS, CSS-токены, 4px-сетка, мёртвый CSS / SVG-биекция, доступность и unit-тесты).
- **Универсальные установщик, обновитель и деинсталлятор (`scripts/`):**
  - `scripts/install.sh` — интерактивный мастер и полностью неинтерактивный режим (`--non-interactive`, `--destdir`) для OpenWrt 24.10 (`opkg`) и OpenWrt 25.12+ (`apk`), с автоопределением ресурсов, тремя профилями (`minimal`, `standard`, `full`) и двумя режимами HTTPS (`lan-selfsigned` без домена и `domain-acme` через Let's Encrypt / `uacme`).
  - `scripts/upgrade.sh` — обновление кода, UI и шаблонов с сохранением пользовательских данных и секретов в `/etc/routerctl/`.
  - `scripts/uninstall.sh` — безопасная остановка сервисов, очистка cron и восстановление пред-установочного бэкапа (`--purge` для полного удаления данных).
- **Безопасность и аудит приватности:**
  - Аутентификация с `sha512-crypt` (50 000 раундов), `__Host-rctl_sid` HttpOnly/SameSite-cookie, защита от перебора паролей (rate-limit в nginx и бэкенде), loopback-изоляция `uhttpd` (`127.0.0.1:8082`) и `sec-panel.inc` / `sec-luci.inc`.
  - Статический сканер приватности и секретов `scripts/check-privacy.py` (проверка ключей, хешей, PII, IP/MAC, метаданных PNG и истории Git).

---

### 🇬🇧 English

#### Added
- **Portable ucode Backend (API v2):**
  - Modular `/usr/lib/routerctl/` backend and unified `/usr/bin/routerctl` + `/usr/bin/routerctl-ssl` CLIs with atomic config writes, `flock` locking, and the canonical `/etc/routerctl/config.json` schema.
  - Dynamic resolution of `lan_ip`, `lan_cidr`, `lan_iface`, `wan_iface`, and `wan_dev` via `config.json` / `ubus` with zero hardcoded personal addresses or MACs.
  - Multi-engine traffic & bypass orchestration: `sing-box` (VLESS / Hysteria2, Bearer-authenticated Clash API, subscriptions, smart server selection & auto-failover), `Zapret2` (`nfqws2` for YouTube & Discord), `TGWS-proxy` (`tg-ws-proxy` for Telegram), and optional `OpenFlux` Exit Node.
  - Per-device toggles (VPN / Zapret2 / TGWS, per-device routing modes & pinned servers, Wake-on-LAN), conflict-checked domain route groups, live connections view with 1-click quick routing, and 1-click "Something won't open?" diagnostics (10-probe suite: exit IP, YouTube, Discord, Telegram, and 6 AI services).
  - 1-hour rolling metrics (WAN traffic, RAM, CPU load) for sparklines and encrypted `AES-256-CBC` (`PBKDF2 100k`) backup & validated restore.
  - Zero-Blip DNS updates (`dnsmasq` `serversfile` + `SIGHUP`), `sing-box` DNS `strategy: "ipv4_only"` paired with `nftables` LAN IPv4 `dns_hijack` (`table inet singbox`), and optional WAN `25-panel-guard.nft` brute-force/flood guard.
- **"Obsidian Precision" Web UI (`frontend/` → `web/`):**
  - Lightweight framework-free SPA with core gzipped payload `< 48 KB` (`~47.95 KB` for `index.html` + `app.css` + `app.js`) under strict CSP with zero inline scripts or styles.
  - Four core views (Dashboard, Bypass Hub, Routes, System), `Ctrl+K` command palette, 27 quick service presets with vector brand icons, resource sparklines, and responsive desktop/mobile layouts.
  - Reproducible build pipeline (`frontend/build.py --sync-web`) enforcing 7 automated quality gates (bundle budget, CSP/XSS sinks, design tokens, 4px spacing grid, dead CSS & SVG bijection, accessibility/copy checks, and unit tests).
- **Universal Installer, Upgrader & Uninstaller (`scripts/`):**
  - `scripts/install.sh` — interactive wizard and unattended mode (`--non-interactive`, `--destdir`) for OpenWrt 24.10 (`opkg`) and OpenWrt 25.12+ (`apk`), featuring hardware detection, three resource profiles (`minimal`, `standard`, `full`), and two HTTPS modes (`lan-selfsigned` with no domain required, and `domain-acme` via Let's Encrypt / `uacme`).
  - `scripts/upgrade.sh` — in-place upgrade of backend, UI, and system templates while preserving all user data and secrets in `/etc/routerctl/`.
  - `scripts/uninstall.sh` — clean service teardown, cron pruning, and pre-install config restoration (`--purge` to also remove `/etc/routerctl/`).
- **Security & Privacy Auditing:**
  - `sha512-crypt` (50,000 rounds) authentication, `__Host-rctl_sid` cookies, dual-layer brute-force rate limiting (nginx + backend), loopback-only `uhttpd` (`127.0.0.1:8082`), and hardened `sec-panel.inc` / `sec-luci.inc` headers.
  - Static privacy & secret auditor `scripts/check-privacy.py` covering keys, hashes, PII, IP/MAC addresses, PNG metadata chunks, and Git history.
