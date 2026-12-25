#!/bin/sh
# RouterCtl Universal OpenWrt Upgrader (POSIX sh / BusyBox ash, --destdir compatible)
# Refreshes backend/, web/, system/, re-renders nginx.conf & nft guard from config.json,
# while strictly preserving all user data & secrets under /etc/routerctl/.
set -eu

SCRIPT_DIR=$(CDPATH="" cd -- "$(dirname -- "$0")" && pwd)
REPO_DIR=$(CDPATH="" cd -- "${SCRIPT_DIR}/.." && pwd)
DESTDIR=""
SKIP_SERVICES=0

log_info() { printf '[routerctl-upgrade] %s\n' "$*"; }
log_warn() { printf '[routerctl-upgrade] WARN: %s\n' "$*" >&2; }
log_err()  { printf '[routerctl-upgrade] ERROR: %s\n' "$*" >&2; }
die()      { log_err "$*"; exit 1; }

usage() {
	cat <<'EOF'
Usage: scripts/upgrade.sh [OPTIONS]

Upgrades RouterCtl backend, web UI, and system templates in place while preserving:
  /etc/routerctl/{config.json,auth.json,clash.secret,servers.json,devices.json,
                  state.json,route-groups.json,zapret-groups.json,cert.pem,key.pem,acme/}
Re-renders nginx.conf (and 25-panel-guard.nft in domain-acme mode) from config.json.

Options:
  --destdir <dir>     Operate on alternate root (enables --skip-services)
  --repo-dir <dir>    Override repository root directory
  --skip-services     Skip live self-checks and service restarts
  -h, --help          Show this help message
EOF
}

while [ "$#" -gt 0 ]; do
	case "$1" in
		--destdir)
			[ "$#" -ge 2 ] || die "Missing value for --destdir"
			DESTDIR="$2"
			shift 2
			;;
		--repo-dir)
			[ "$#" -ge 2 ] || die "Missing value for --repo-dir"
			REPO_DIR="$2"
			shift 2
			;;
		--skip-services)
			SKIP_SERVICES=1
			shift
			;;
		-h|--help)
			usage
			exit 0
			;;
		*)
			die "Unknown option: $1 (use --help)"
			;;
	esac
done

if [ "$DESTDIR" = "/" ]; then
	DESTDIR=""
elif [ -n "$DESTDIR" ]; then
	DESTDIR=$(printf '%s' "$DESTDIR" | sed 's:/*$::')
	SKIP_SERVICES=1
fi

CFG_FILE="${DESTDIR}/etc/routerctl/config.json"
[ -r "$CFG_FILE" ]                         || die "Missing ${CFG_FILE}; run scripts/install.sh first"
[ -d "${REPO_DIR}/backend/lib/routerctl" ] || die "Missing ${REPO_DIR}/backend/lib/routerctl"
[ -d "${REPO_DIR}/system/nginx" ]          || die "Missing ${REPO_DIR}/system/nginx"
[ -d "${REPO_DIR}/web" ]                   || die "Missing ${REPO_DIR}/web"

# Read flat JSON fields from config.json (jsonfilter -> ucode -> pure POSIX awk fallback)
read_cfg_val() {
	_key="$1"
	_def="$2"
	_val=""
	if command -v jsonfilter >/dev/null 2>&1; then
		_val=$(jsonfilter -i "$CFG_FILE" -e "@.${_key}" 2>/dev/null || true)
	elif command -v ucode >/dev/null 2>&1; then
		_val=$(ucode -e '
			import * as fs from "fs";
			try {
				let c = json(fs.readfile(ARGV[0]) || "{}");
				let v = c[ARGV[1]];
				if (type(v) == "bool") print(v ? "true" : "false");
				else if (v != null) print("" + v);
			} catch (e) {}
		' -- "$CFG_FILE" "$_key" 2>/dev/null || true)
	else
		_val=$(awk -v k="$_key" '
		{
			pat = "\"" k "\"[ \t]*:[ \t]*"
			if (match($0, pat)) {
				rest = substr($0, RSTART + RLENGTH)
				if (substr(rest, 1, 1) == "\"") {
					rest = substr(rest, 2)
					out = ""
					esc = 0
					for (i = 1; i <= length(rest); i++) {
						ch = substr(rest, i, 1)
						if (esc) { out = out ch; esc = 0 }
						else if (ch == "\\") { esc = 1 }
						else if (ch == "\"") { print out; exit }
						else { out = out ch }
					}
				} else {
					sub(/[, \t\r}].*$/, "", rest)
					print rest
					exit
				}
			}
		}' "$CFG_FILE" 2>/dev/null || true)
	fi
	if [ -n "$_val" ]; then
		printf '%s\n' "$_val"
	else
		printf '%s\n' "$_def"
	fi
}

render_template() {
	_rt_src="$1"
	_rt_dst="$2"
	shift 2
	_rt_keys="$*"
	_rt_tmp="${_rt_dst}.tmp.$$"
	RCTL_TPL_KEYS="$_rt_keys" awk '
	function repl_all(str, pat, val,    out, pos, plen) {
		out = ""
		plen = length(pat)
		if (plen == 0) return str
		while ((pos = index(str, pat)) > 0) {
			out = out substr(str, 1, pos - 1) val
			str = substr(str, pos + plen)
		}
		return out str
	}
	BEGIN {
		nkeys = split(ENVIRON["RCTL_TPL_KEYS"], keys, " ")
	}
	{
		line = $0
		for (i = 1; i <= nkeys; i++) {
			k = keys[i]
			if (k != "") line = repl_all(line, "__" k "__", ENVIRON["TPL_" k])
		}
		print line
	}
	' "$_rt_src" > "$_rt_tmp" || { rm -f "$_rt_tmp"; return 1; }
	mv -f "$_rt_tmp" "$_rt_dst"
}

HTTPS_MODE=$(read_cfg_val https_mode "lan-selfsigned")
PANEL_DOMAIN=$(read_cfg_val panel_domain "")
WWW_RAW=$(read_cfg_val www_redirect "false")
LUCI_DOMAIN=$(read_cfg_val luci_domain "")
PANEL_PORT=$(read_cfg_val panel_port "")
LAN_IP=$(read_cfg_val lan_ip "192.168.1.1")
LAN_CIDR=$(read_cfg_val lan_cidr "192.168.1.0/24")
WAN_IFACE=$(read_cfg_val wan_iface "wan")
WAN_DEV=$(read_cfg_val wan_dev "")

WWW_REDIRECT=0
case "$WWW_RAW" in true|1) WWW_REDIRECT=1 ;; esac

if [ -z "$PANEL_PORT" ]; then
	if [ "$HTTPS_MODE" = "domain-acme" ]; then PANEL_PORT="443"; else PANEL_PORT="8443"; fi
fi

log_info "Loaded ${CFG_FILE} (mode=${HTTPS_MODE}, port=${PANEL_PORT}, lan=${LAN_IP})"

# 1. Refresh backend/
rm -rf "${DESTDIR}/usr/lib/routerctl"
mkdir -p "${DESTDIR}/usr/lib/routerctl"
cp -R "${REPO_DIR}/backend/lib/routerctl/." "${DESTDIR}/usr/lib/routerctl/"
find "${DESTDIR}/usr/lib/routerctl" -type d -exec chmod 755 {} +
find "${DESTDIR}/usr/lib/routerctl" -type f -exec chmod 644 {} +
[ -f "${DESTDIR}/usr/lib/routerctl/acme-hook.sh" ] && chmod 700 "${DESTDIR}/usr/lib/routerctl/acme-hook.sh"

mkdir -p "${DESTDIR}/usr/bin"
cp "${REPO_DIR}/backend/bin/routerctl"     "${DESTDIR}/usr/bin/routerctl"
cp "${REPO_DIR}/backend/bin/routerctl-ssl" "${DESTDIR}/usr/bin/routerctl-ssl"
chmod 755 "${DESTDIR}/usr/bin/routerctl" "${DESTDIR}/usr/bin/routerctl-ssl"

# 2. Refresh web/ + cgi-bin/api
rm -rf "${DESTDIR}/www-panel"
mkdir -p "${DESTDIR}/www-panel/cgi-bin"
cp -R "${REPO_DIR}/web/." "${DESTDIR}/www-panel/"
find "${DESTDIR}/www-panel" -type d -exec chmod 755 {} +
find "${DESTDIR}/www-panel" -type f -exec chmod 644 {} +
cp "${REPO_DIR}/backend/cgi-bin/api" "${DESTDIR}/www-panel/cgi-bin/api"
chmod 755 "${DESTDIR}/www-panel/cgi-bin/api"
log_info "Updated backend and web UI files"

# 3. Refresh system/ init.d, hotplug.d, nginx includes, nft guard
mkdir -p "${DESTDIR}/etc/init.d" "${DESTDIR}/etc/hotplug.d/iface" "${DESTDIR}/etc/nftables.d" "${DESTDIR}/etc/nginx/conf.d"
for _s in routerctl-fw vpn-router tg-ws-proxy openflux; do
	cp "${REPO_DIR}/system/init.d/${_s}" "${DESTDIR}/etc/init.d/${_s}"
	chmod 755 "${DESTDIR}/etc/init.d/${_s}"
done
cp "${REPO_DIR}/system/hotplug.d/90-routerctl-wan" "${DESTDIR}/etc/hotplug.d/iface/90-routerctl-wan"
chmod 755 "${DESTDIR}/etc/hotplug.d/iface/90-routerctl-wan"

cp "${REPO_DIR}/system/nginx/sec-panel.inc" "${DESTDIR}/etc/nginx/conf.d/sec-panel.inc"
cp "${REPO_DIR}/system/nginx/sec-luci.inc"  "${DESTDIR}/etc/nginx/conf.d/sec-luci.inc"
chmod 644 "${DESTDIR}/etc/nginx/conf.d/sec-panel.inc" "${DESTDIR}/etc/nginx/conf.d/sec-luci.inc"

_guard_dst="${DESTDIR}/etc/nftables.d/25-panel-guard.nft"
if [ "$HTTPS_MODE" = "domain-acme" ]; then
	_eff_wan_dev="${WAN_DEV:-$WAN_IFACE}"
	[ -n "$_eff_wan_dev" ] || _eff_wan_dev="wan"
	(
		export TPL_WAN_DEV="$_eff_wan_dev"
		export TPL_PANEL_PORT="$PANEL_PORT"
		render_template "${REPO_DIR}/system/nftables.d/25-panel-guard.nft.tpl" "$_guard_dst" WAN_DEV PANEL_PORT
	) || die "Failed to render ${_guard_dst}"
	chmod 644 "$_guard_dst"
else
	rm -f "$_guard_dst"
fi

# 4. Re-render nginx.conf from config.json
_ng_dst="${DESTDIR}/etc/nginx/nginx.conf"
if [ "$HTTPS_MODE" = "lan-selfsigned" ]; then
	(
		export TPL_LAN_IP="$LAN_IP"
		export TPL_LAN_CIDR="$LAN_CIDR"
		export TPL_PANEL_PORT="$PANEL_PORT"
		render_template "${REPO_DIR}/system/nginx/nginx-lan.conf.tpl" "$_ng_dst" LAN_IP LAN_CIDR PANEL_PORT
	) || die "Failed to render ${_ng_dst} (lan-selfsigned)"
else
	[ -n "$PANEL_DOMAIN" ] || die "domain-acme mode in ${CFG_FILE} has empty panel_domain"
	_psuf=""
	[ "$PANEL_PORT" != "443" ] && _psuf=":${PANEL_PORT}"
	_panel_names="$PANEL_DOMAIN"
	[ "$WWW_REDIRECT" -eq 1 ] && _panel_names="${PANEL_DOMAIN} www.${PANEL_DOMAIN}"

	_http_blocks="	server {
		listen ${LAN_IP}:80;
		server_name ${_panel_names};
		return 301 https://${PANEL_DOMAIN}${_psuf}\$request_uri;
	}"
	if [ -n "$LUCI_DOMAIN" ]; then
		_http_blocks="${_http_blocks}

	server {
		listen ${LAN_IP}:80;
		server_name ${LUCI_DOMAIN};
		return 301 https://${LUCI_DOMAIN}${_psuf}\$request_uri;
	}"
	fi

	_www_block=""
	if [ "$WWW_REDIRECT" -eq 1 ]; then
		_www_block="
	# --- Panel HTTPS WWW Redirect (www.${PANEL_DOMAIN} -> ${PANEL_DOMAIN}) ---
	server {
		listen 0.0.0.0:${PANEL_PORT} ssl;
		http2 on;
		server_name www.${PANEL_DOMAIN};

		ssl_certificate /etc/routerctl/cert.pem;
		ssl_certificate_key /etc/routerctl/key.pem;

		add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;
		return 301 https://${PANEL_DOMAIN}${_psuf}\$request_uri;
	}"
	fi

	_luci_block=""
	if [ -n "$LUCI_DOMAIN" ]; then
		_luci_block="
	# --- LuCI HTTPS (${LUCI_DOMAIN} — LAN direct, WAN HTTP Basic Auth + rate limits) ---
	server {
		listen 0.0.0.0:${PANEL_PORT} ssl;
		http2 on;
		server_name ${LUCI_DOMAIN};

		ssl_certificate /etc/routerctl/cert.pem;
		ssl_certificate_key /etc/routerctl/key.pem;

		access_log syslog:server=unix:/dev/log,facility=daemon,tag=nginx_auth,severity=notice,nohostname auth_min if=\$log_fail;

		client_max_body_size 1m;
		limit_conn per_ip 20;
		limit_req zone=luci_req burst=15 nodelay;

		satisfy any;
		allow ${LAN_CIDR};
		allow 127.0.0.1;
		deny all;
		auth_basic \"OpenWrt Admin\";
		auth_basic_user_file /etc/nginx/.htpasswd;

		include /etc/nginx/conf.d/sec-luci.inc;

		location ~ ^/ubus(/|\$) {
			include /etc/nginx/conf.d/sec-luci.inc;
			limit_req zone=luci_ubus burst=20 nodelay;
			client_max_body_size 64k;
			client_body_buffer_size 64k;
			proxy_hide_header X-Frame-Options;
			proxy_hide_header X-Content-Type-Options;
			proxy_pass http://127.0.0.1:8081;
			proxy_http_version 1.1;
			proxy_set_header Authorization \"\";
			proxy_set_header Host \$http_host;
			proxy_set_header X-Real-IP \$remote_addr;
			proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
			proxy_set_header X-Forwarded-Proto https;
			proxy_read_timeout 90s;
			proxy_connect_timeout 5s;
			proxy_buffering off;
		}

		location = /cgi-bin/cgi-upload {
			include /etc/nginx/conf.d/sec-luci.inc;
			client_max_body_size 64m;
			proxy_hide_header X-Frame-Options;
			proxy_hide_header X-Content-Type-Options;
			proxy_pass http://127.0.0.1:8081;
			proxy_http_version 1.1;
			proxy_set_header Authorization \"\";
			proxy_set_header Host \$http_host;
			proxy_set_header X-Real-IP \$remote_addr;
			proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
			proxy_set_header X-Forwarded-Proto https;
			proxy_read_timeout 180s;
			proxy_connect_timeout 5s;
			proxy_buffering off;
		}

		location / {
			include /etc/nginx/conf.d/sec-luci.inc;
			proxy_hide_header X-Frame-Options;
			proxy_hide_header X-Content-Type-Options;
			proxy_pass http://127.0.0.1:8081;
			proxy_http_version 1.1;
			proxy_set_header Authorization \"\";
			proxy_set_header Host \$http_host;
			proxy_set_header X-Real-IP \$remote_addr;
			proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
			proxy_set_header X-Forwarded-Proto https;
			proxy_redirect http://127.0.0.1:8081/ /;
			proxy_redirect http://${LUCI_DOMAIN}/ https://${LUCI_DOMAIN}${_psuf}/;
			proxy_read_timeout 90s;
			proxy_connect_timeout 5s;
			proxy_buffering off;
		}
	}"
	fi

	(
		export TPL_LAN_IP="$LAN_IP"
		export TPL_LAN_CIDR="$LAN_CIDR"
		export TPL_PANEL_PORT="$PANEL_PORT"
		export TPL_PANEL_DOMAIN="$PANEL_DOMAIN"
		export TPL_LAN_HTTP_REDIRECT_BLOCKS="$_http_blocks"
		export TPL_WWW_BLOCK="$_www_block"
		export TPL_LUCI_BLOCK="$_luci_block"
		render_template "${REPO_DIR}/system/nginx/nginx-domain.conf.tpl" "$_ng_dst" \
			LAN_IP LAN_CIDR PANEL_PORT PANEL_DOMAIN LAN_HTTP_REDIRECT_BLOCKS WWW_BLOCK LUCI_BLOCK
	) || die "Failed to render ${_ng_dst} (domain-acme)"
fi
chmod 644 "$_ng_dst"
log_info "Re-rendered ${_ng_dst} (mode=${HTTPS_MODE})"

# 5. Re-sync managed cron entries (deduplicated, 0600)
mkdir -p "${DESTDIR}/etc/crontabs"
_ct="${DESTDIR}/etc/crontabs/root"
_ct_tmp="${_ct}.tmp.$$"
(
	umask 077
	if [ -f "$_ct" ]; then
		awk '
			/\/usr\/bin\/routerctl watchdog/ { next }
			/\/usr\/bin\/routerctl sub-update/ { next }
			/\/usr\/bin\/routerctl smart-select/ { next }
			/\/usr\/bin\/routerctl-ssl/ { next }
			/nft flush set inet fw4 panel_conn/ { next }
			{ print }
		' "$_ct" > "$_ct_tmp"
	else
		: > "$_ct_tmp"
	fi
	cat >> "$_ct_tmp" <<'EOF'
* * * * * /usr/bin/routerctl watchdog
0 */12 * * * mkdir -p /var/run/routerctl && chmod 700 /var/run/routerctl && /usr/bin/routerctl sub-update >/var/run/routerctl/sub.last 2>&1
5 */12 * * * mkdir -p /var/run/routerctl && chmod 700 /var/run/routerctl && /usr/bin/routerctl smart-select >/var/run/routerctl/smart.last 2>&1
EOF
	if [ "$HTTPS_MODE" = "domain-acme" ]; then
		cat >> "$_ct_tmp" <<'EOF'
17 4 * * * mkdir -p /var/run/routerctl && chmod 700 /var/run/routerctl && /usr/bin/routerctl-ssl renew >/var/run/routerctl/ssl.last 2>&1
0 */6 * * * nft flush set inet fw4 panel_conn 2>/dev/null
EOF
	fi
	chmod 600 "$_ct_tmp"
	mv -f "$_ct_tmp" "$_ct"
) || { rm -f "$_ct_tmp"; die "Failed to update ${_ct}"; }
log_info "Synced cron entries (0600): ${_ct}"

# 6. Live self-checks & graceful service restarts
if [ "$SKIP_SERVICES" -eq 0 ] && [ -z "$DESTDIR" ]; then
	rm -rf /tmp/routerctl-bc /var/run/routerctl/bc 2>/dev/null || true

	if command -v ucode >/dev/null 2>&1; then
		ucode -c -o /dev/null /usr/bin/routerctl     || die "ucode -c failed on /usr/bin/routerctl"
		ucode -c -o /dev/null /www-panel/cgi-bin/api || die "ucode -c failed on /www-panel/cgi-bin/api"
		find /usr/lib/routerctl -name '*.uc' -type f | while IFS= read -r _ucf; do
			ucode -c -o /dev/null -e "import * as _m from \"${_ucf}\";" || exit 1
		done || die "ucode module import check failed in /usr/lib/routerctl"
	fi
	if command -v nginx >/dev/null 2>&1; then
		nginx -t || die "nginx -t failed"
	fi
	if command -v fw4 >/dev/null 2>&1; then
		fw4 check || die "fw4 check failed"
	fi

	[ -x /etc/init.d/uhttpd ]       && /etc/init.d/uhttpd restart
	[ -x /etc/init.d/nginx ]        && /etc/init.d/nginx restart
	[ "$HTTPS_MODE" = "domain-acme" ] && [ -x /etc/init.d/firewall ] && /etc/init.d/firewall reload || true
	[ -x /etc/init.d/routerctl-fw ] && /etc/init.d/routerctl-fw reload || true
	if [ -x /etc/init.d/vpn-router ] && pidof sing-box >/dev/null 2>&1; then
		/usr/bin/routerctl reload-fast >/dev/null 2>&1 || /etc/init.d/vpn-router reload || true
	fi
	if [ -x /etc/init.d/tg-ws-proxy ] && pidof tg-ws-proxy >/dev/null 2>&1; then
		/etc/init.d/tg-ws-proxy reload || true
	fi
	if [ -x /etc/init.d/openflux ] && pidof openflux >/dev/null 2>&1; then
		/etc/init.d/openflux reload || true
	fi
fi

log_info "RouterCtl upgrade complete (all /etc/routerctl user configs & secrets preserved)."
