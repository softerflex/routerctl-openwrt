#!/bin/sh
# RouterCtl Universal OpenWrt Uninstaller (POSIX sh / BusyBox ash, --destdir compatible)
# Stops services, removes RouterCtl files/cron, restores pre-install backup,
# and preserves /etc/routerctl user data unless --purge is explicitly passed.
set -eu

DESTDIR=""
PURGE=0
SKIP_SERVICES=0
ASSUME_YES=0

log_info() { printf '[routerctl-uninstall] %s\n' "$*"; }
log_warn() { printf '[routerctl-uninstall] WARN: %s\n' "$*" >&2; }
log_err()  { printf '[routerctl-uninstall] ERROR: %s\n' "$*" >&2; }
die()      { log_err "$*"; exit 1; }

usage() {
	cat <<'EOF'
Usage: scripts/uninstall.sh [OPTIONS]

Removes RouterCtl code, web UI, init/hotplug scripts, managed cron entries,
and WAN panel guard, and restores the pre-install nginx/uhttpd/cron backup.
User configuration and backups under /etc/routerctl are kept unless --purge is set.

Options:
  --destdir <dir>     Operate on alternate root (enables --skip-services)
  --purge             Also delete /etc/routerctl (config, auth, servers, backups)
  --skip-services     Do not stop/reload live OpenWrt services or nftables
  --yes, -y, --non-interactive
                      Skip confirmation prompt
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
		--purge)
			PURGE=1
			shift
			;;
		--skip-services)
			SKIP_SERVICES=1
			shift
			;;
		--yes|-y|--non-interactive)
			ASSUME_YES=1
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

if [ "$ASSUME_YES" -eq 0 ] && [ -t 0 ] && [ -t 1 ]; then
	if [ "$PURGE" -eq 1 ]; then
		printf 'Uninstall RouterCtl from %s AND PURGE /etc/routerctl? [y/N]: ' "${DESTDIR:-/}" >&2
	else
		printf 'Uninstall RouterCtl from %s (preserving /etc/routerctl)? [y/N]: ' "${DESTDIR:-/}" >&2
	fi
	IFS= read -r _ans || _ans=""
	case "$_ans" in
		y|Y|yes|YES) ;;
		*) log_info "Aborted."; exit 0 ;;
	esac
fi

# 1. Stop and disable live services
if [ "$SKIP_SERVICES" -eq 0 ] && [ -z "$DESTDIR" ]; then
	for _svc in openflux tg-ws-proxy vpn-router routerctl-fw; do
		if [ -x "/etc/init.d/${_svc}" ]; then
			"/etc/init.d/${_svc}" stop    >/dev/null 2>&1 || true
			"/etc/init.d/${_svc}" disable >/dev/null 2>&1 || true
			log_info "Stopped and disabled service: ${_svc}"
		fi
	done
	if command -v nft >/dev/null 2>&1; then
		nft delete table inet singbox        2>/dev/null || true
		nft delete table inet tg_ws_proxy_rs 2>/dev/null || true
	fi
fi

# 2. Remove RouterCtl cron lines cleanly
_ct="${DESTDIR}/etc/crontabs/root"
if [ -f "$_ct" ]; then
	_tmp="${_ct}.tmp.$$"
	(
		umask 077
		awk '
			/\/usr\/bin\/routerctl watchdog/ { next }
			/\/usr\/bin\/routerctl sub-update/ { next }
			/\/usr\/bin\/routerctl smart-select/ { next }
			/\/usr\/bin\/routerctl-ssl/ { next }
			/nft flush set inet fw4 panel_conn/ { next }
			{ print }
		' "$_ct" > "$_tmp"
		chmod 600 "$_tmp"
		mv -f "$_tmp" "$_ct"
	) || { rm -f "$_tmp"; log_warn "Could not prune ${_ct}"; }
	log_info "Cleaned RouterCtl cron entries from ${_ct}"
fi

# 3. Remove RouterCtl code, web UI, init scripts, hotplug, nft guard, nginx includes
rm -rf "${DESTDIR}/usr/lib/routerctl"
rm -f  "${DESTDIR}/usr/bin/routerctl" "${DESTDIR}/usr/bin/routerctl-ssl"
rm -rf "${DESTDIR}/www-panel"
rm -f  "${DESTDIR}/etc/init.d/routerctl-fw" \
       "${DESTDIR}/etc/init.d/vpn-router" \
       "${DESTDIR}/etc/init.d/tg-ws-proxy" \
       "${DESTDIR}/etc/init.d/openflux"
rm -f  "${DESTDIR}/etc/hotplug.d/iface/90-routerctl-wan"
rm -f  "${DESTDIR}/etc/nftables.d/25-panel-guard.nft"
rm -f  "${DESTDIR}/etc/nginx/conf.d/sec-panel.inc" \
       "${DESTDIR}/etc/nginx/conf.d/sec-luci.inc"

if [ -z "$DESTDIR" ]; then
	rm -rf /var/run/routerctl /var/lock/routerctl /var/run/routerctl-ssl /tmp/routerctl-bc 2>/dev/null || true
fi
log_info "Removed RouterCtl binaries, libraries, web UI, and system hooks"

# 4. Restore pre-install backup (nginx.conf, UCI nginx/uhttpd/dhcp/firewall, crontabs/root) if present
_bkp="${DESTDIR}/etc/routerctl/install-backup.tar.gz"
if [ -f "$_bkp" ]; then
	_root="${DESTDIR:-/}"
	tar -xzf "$_bkp" -C "$_root" || log_warn "Partial error while extracting ${_bkp}"
	log_info "Restored pre-install configuration from ${_bkp}"
else
	# Clean up RouterCtl UCI/config modifications when no backup tarball exists
	if [ -z "$DESTDIR" ] && command -v uci >/dev/null 2>&1; then
		if uci -q get uhttpd.panel >/dev/null 2>&1; then
			uci -q delete uhttpd.panel || true
		fi
		if uci -q get uhttpd.main >/dev/null 2>&1; then
			_cur_http=$(uci -q get uhttpd.main.listen_http 2>/dev/null || true)
			if [ "$_cur_http" = "127.0.0.1:8081" ]; then
				uci -q delete uhttpd.main.listen_http || true
				uci add_list uhttpd.main.listen_http='0.0.0.0:80'
				uci add_list uhttpd.main.listen_http='[::]:80'
			fi
		fi
		uci commit uhttpd >/dev/null 2>&1 || true

		if uci -q get firewall.panel_wan >/dev/null 2>&1; then
			uci -q delete firewall.panel_wan || true
			uci commit firewall >/dev/null 2>&1 || true
		fi

		if [ "$(uci -q get dhcp.@dnsmasq[0].serversfile 2>/dev/null || true)" = "/tmp/routerctl-dns.servers" ]; then
			uci -q delete dhcp.@dnsmasq[0].serversfile || true
			uci -q delete dhcp.@dnsmasq[0].noresolv || true
			uci commit dhcp >/dev/null 2>&1 || true
		fi

		if [ "$(uci -q get nginx.global.uci_enable 2>/dev/null || true)" = "false" ]; then
			uci set nginx.global.uci_enable='true'
			uci commit nginx >/dev/null 2>&1 || true
		fi
		log_info "Cleaned RouterCtl UCI settings (uhttpd, firewall, dhcp, nginx)"
	else
		if [ -f "${DESTDIR}/etc/config/uhttpd" ]; then
			_uh="${DESTDIR}/etc/config/uhttpd"
			_tmp="${_uh}.tmp.$$"
			awk '
				/^# RouterCtl Panel uHTTPd/ { skip_hdr=1; next }
				skip_hdr && /^# Never expose uhttpd\.panel/ { skip_hdr=0; next }
				{ skip_hdr=0 }
				/^config uhttpd '\''panel'\''/ || /^config uhttpd "panel"/ || /^config uhttpd panel$/ { in_panel=1; in_main=0; next }
				/^config uhttpd '\''main'\''/ || /^config uhttpd "main"/ || /^config uhttpd main$/ { in_panel=0; in_main=1; print; next }
				/^config / { in_panel=0; in_main=0 }
				in_panel { next }
				in_main && /^[ \t]*list[ \t]+listen_http[ \t]+'\''127\.0\.0\.1:8081'\''/ {
					print "\tlist listen_http '\''0.0.0.0:80'\''"
					print "\tlist listen_http '\''[::]:80'\''"
					next
				}
				{ print }
			' "$_uh" > "$_tmp" && mv -f "$_tmp" "$_uh"
			rm -f "$_tmp"
		fi
		if [ -f "${DESTDIR}/etc/config/firewall" ]; then
			_fwc="${DESTDIR}/etc/config/firewall"
			_tmp="${_fwc}.tmp.$$"
			awk '
				/^config rule '\''panel_wan'\''/ || /^config rule "panel_wan"/ || /^config rule panel_wan$/ { in_pw=1; next }
				in_pw && /^config / { in_pw=0 }
				!in_pw { print }
			' "$_fwc" > "$_tmp" && mv -f "$_tmp" "$_fwc"
			rm -f "$_tmp"
		fi
		if [ -f "${DESTDIR}/etc/config/dhcp" ]; then
			_dhc="${DESTDIR}/etc/config/dhcp"
			_tmp="${_dhc}.tmp.$$"
			awk '
				/^[ \t]*option[ \t]+serversfile[ \t]+'\''\/tmp\/routerctl-dns\.servers'\''/ { next }
				/^[ \t]*option[ \t]+noresolv[ \t]+'\''1'\''/ { next }
				{ print }
			' "$_dhc" > "$_tmp" && mv -f "$_tmp" "$_dhc"
			rm -f "$_tmp"
		fi
		if [ -f "${DESTDIR}/etc/config/nginx" ]; then
			_ngc="${DESTDIR}/etc/config/nginx"
			_tmp="${_ngc}.tmp.$$"
			awk '
				/^[ \t]*option[ \t]+uci_enable[ \t]+'\''false'\''/ { print "\toption uci_enable '\''true'\''"; next }
				{ print }
			' "$_ngc" > "$_tmp" && mv -f "$_tmp" "$_ngc"
			rm -f "$_tmp"
		fi
		log_info "Cleaned RouterCtl stanzas from ${DESTDIR}/etc/config/{uhttpd,firewall,dhcp,nginx}"
	fi
fi

# 5. Optional purge of /etc/routerctl (and generated /etc/nginx/.htpasswd)
if [ "$PURGE" -eq 1 ]; then
	rm -rf "${DESTDIR}/etc/routerctl"
	rm -f  "${DESTDIR}/etc/nginx/.htpasswd"
	log_info "Purged ${DESTDIR}/etc/routerctl and ${DESTDIR}/etc/nginx/.htpasswd"
else
	log_info "Preserved user data and backups in ${DESTDIR}/etc/routerctl (pass --purge to delete)"
fi

# 6. Reload host services cleanly
if [ "$SKIP_SERVICES" -eq 0 ] && [ -z "$DESTDIR" ]; then
	rm -f /tmp/routerctl-dns.servers 2>/dev/null || true
	[ -x /etc/init.d/dnsmasq ]  && /etc/init.d/dnsmasq restart  >/dev/null 2>&1 || true
	[ -x /etc/init.d/firewall ] && /etc/init.d/firewall reload  >/dev/null 2>&1 || true
	[ -x /etc/init.d/uhttpd ]   && /etc/init.d/uhttpd restart   >/dev/null 2>&1 || true
	if [ -x /etc/init.d/nginx ] && command -v nginx >/dev/null 2>&1; then
		if nginx -t >/dev/null 2>&1; then
			/etc/init.d/nginx restart >/dev/null 2>&1 || true
		else
			/etc/init.d/nginx stop >/dev/null 2>&1 || true
			log_warn "Restored nginx.conf failed nginx -t; nginx left stopped."
		fi
	fi
	[ -x /etc/init.d/cron ] && /etc/init.d/cron restart >/dev/null 2>&1 || true
fi

log_info "RouterCtl uninstall complete."
