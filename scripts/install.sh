#!/bin/sh
# RouterCtl Universal OpenWrt Installer (OpenWrt 24.10 - 25.12+, opkg & apk, BusyBox ash / POSIX sh)
# Supports interactive wizard AND full --non-interactive / --destdir sandbox installation.
set -eu

SCRIPT_DIR=$(CDPATH="" cd -- "$(dirname -- "$0")" && pwd)
REPO_DIR=$(CDPATH="" cd -- "${SCRIPT_DIR}/.." && pwd)

# Defaults
NON_INTERACTIVE=0
DESTDIR=""
PROFILE=""
PROFILE_EXPLICIT=0
HTTPS_MODE=""
HTTPS_MODE_EXPLICIT=0
PANEL_PORT=""
PANEL_DOMAIN=""
WWW_REDIRECT=0
LUCI_DOMAIN=""
LUCI_URL=""
ACME_EMAIL=""
BRAND_NAME="RouterCtl"
LAN_IP=""
LAN_CIDR=""
LAN_IFACE=""
WAN_IFACE=""
WAN_DEV=""
PASSWORD=""
PASSWORD_FILE=""
PKG_MGR="auto"
SKIP_PKG=0
SKIP_SERVICES=0
FORCE=0

# Detected host facts
OPENWRT_RELEASE="unknown"
HOST_ARCH="unknown"
RAM_TOTAL_MB=0
RAM_AVAIL_MB=0
FLASH_FREE_MB=0
HAS_ZRAM=0

log_info()  { printf '[routerctl] %s\n' "$*"; }
log_warn()  { printf '[routerctl] WARN: %s\n' "$*" >&2; }
log_err()   { printf '[routerctl] ERROR: %s\n' "$*" >&2; }
die()       { log_err "$*"; exit 1; }

usage() {
	cat <<'EOF'
Usage: scripts/install.sh [OPTIONS]

Universal OpenWrt installer for RouterCtl (OpenWrt 24.10-25.12+, apk & opkg).
Runs an interactive wizard when attached to a TTY, or unattended with --non-interactive.

Options:
  --non-interactive, -y         Run without interactive prompts
  --destdir <dir>               Install into alternate root (enables --skip-services)
  --repo-dir <dir>              Override repository root directory
  --profile minimal|standard|full
                                Resource profile (default: auto-recommended from RAM/Flash)
  --https-mode lan-selfsigned|domain-acme
                                HTTPS mode (default: lan-selfsigned)
  --panel-port <port>           Panel HTTPS port (default: 8443 lan-selfsigned, 443 domain-acme)
  --domain <hostname>           Panel domain name (required for domain-acme, e.g. panel.example.com)
  --www-redirect                Enable HTTPS 301 redirect from www.<domain> to <domain>
  --luci-domain <hostname>      Optional HTTPS domain for LuCI (e.g. luci.example.com)
  --luci-url <url>              Optional explicit LuCI URL override (http:// or https://)
  --acme-email <email>          Optional ACME account email (e.g. admin@example.com)
  --brand <name>                UI brand name (default: RouterCtl)
  --lan-ip <ipv4>               Router LAN IPv4 (auto-detected, fallback 192.168.1.1)
  --lan-cidr <cidr>             Router LAN CIDR (auto-detected, fallback 192.168.1.0/24)
  --lan-iface <iface>           LAN bridge/interface (auto-detected, fallback br-lan)
  --wan-iface <iface>           OpenWrt WAN logical interface (default: wan)
  --wan-dev <dev>               WAN L3 Linux device (auto-detected from WAN interface)
  --password <pw>               Initial panel password (8-256 chars; never logged)
  --password-file <file>        Read initial panel password from first line of file
  --pkg-mgr auto|apk|opkg       Package manager selection (default: auto)
  --skip-pkg                    Skip installing OpenWrt packages
  --skip-services               Skip service enable/restart and live runtime checks
  --force                       Bypass RAM/Flash minimum resource checks
  -h, --help                    Show this help message
EOF
}

# --- Validation Helpers ---

is_valid_port() {
	case "$1" in
		""|*[!0-9]*) return 1 ;;
	esac
	[ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

is_valid_ipv4() {
	case "$1" in
		""|*[!0-9.]*|.*|*.) return 1 ;;
	esac
	_old_ifs="$IFS"
	IFS="."
	set -- $1
	IFS="$_old_ifs"
	[ "$#" -eq 4 ] || return 1
	for _o in "$1" "$2" "$3" "$4"; do
		case "$_o" in
			""|*[!0-9]*) return 1 ;;
		esac
		[ "$_o" -ge 0 ] && [ "$_o" -le 255 ] || return 1
	done
	return 0
}

is_valid_cidr() {
	case "$1" in
		*/*) ;;
		*) return 1 ;;
	esac
	_ip_part="${1%/*}"
	_pfx_part="${1#*/}"
	is_valid_ipv4 "$_ip_part" || return 1
	case "$_pfx_part" in
		""|*[!0-9]*) return 1 ;;
	esac
	[ "$_pfx_part" -ge 0 ] && [ "$_pfx_part" -le 32 ]
}

is_valid_iface() {
	case "$1" in
		""|*[!A-Za-z0-9_.-]*) return 1 ;;
	esac
	[ "${#1}" -le 32 ]
}

is_valid_domain() {
	_d=$(printf '%s' "$1" | tr 'A-Z' 'a-z')
	case "$_d" in
		""|.*|*.|*..*|*[!a-z0-9.-]*) return 1 ;;
		*.*) ;;
		*) return 1 ;;
	esac
	[ "${#_d}" -le 253 ] || return 1
	_old_ifs="$IFS"
	IFS="."
	set -- $_d
	IFS="$_old_ifs"
	for _lbl in "$@"; do
		case "$_lbl" in
			""|-*|*-) return 1 ;;
		esac
		[ "${#_lbl}" -le 63 ] || return 1
	done
	return 0
}

is_valid_email() {
	[ -z "$1" ] && return 0
	case "$1" in
		*[[:space:]]*|*\"*|*\'*|*\`*|*\$*|*\;*|*\\*) return 1 ;;
		*@*.*) ;;
		*) return 1 ;;
	esac
	[ "${#1}" -le 128 ]
}

is_valid_url() {
	[ -z "$1" ] && return 0
	case "$1" in
		http://*|https://*) ;;
		*) return 1 ;;
	esac
	case "$1" in
		*[[:space:]]*|*\"*|*\'*|*\<*|*\>*) return 1 ;;
	esac
	[ "${#1}" -le 256 ]
}

is_valid_brand() {
	[ -n "$1" ] && [ "${#1}" -le 48 ] || return 1
	_chk=$(printf '%s' "$1" | awk 'BEGIN{bad=0} /[[:cntrl:]]/{bad=1} END{print bad}')
	[ "$_chk" = "0" ]
}

is_valid_password() {
	_plen=${#1}
	[ "$_plen" -ge 8 ] && [ "$_plen" -le 256 ] || return 1
	_cr=$(printf '\r')
	case "$1" in
		*"$_cr"*) return 1 ;;
	esac
	case "$1" in
		*"
"*) return 1 ;;
	esac
	return 0
}

json_escape() {
	printf '%s' "$1" | awk '
	BEGIN { ORS="" }
	{
		if (NR > 1) printf "\\n"
		gsub(/\\/, "\\\\")
		gsub(/"/, "\\\"")
		gsub(/\t/, "\\t")
		gsub(/\r/, "")
		printf "%s", $0
	}'
}

# Literal placeholder substitution via awk index()/substr() (no delimiter or regex/ampersand issues)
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

compute_cidr() {
	_cc_ip="$1"
	_cc_mask="${2:-255.255.255.0}"
	awk -v ip="$_cc_ip" -v mask="$_cc_mask" '
	function bitand(a, b,    r, p) {
		r = 0; p = 1
		while (a > 0 && b > 0) {
			if ((a % 2) == 1 && (b % 2) == 1) r += p
			a = int(a / 2); b = int(b / 2); p *= 2
		}
		return r
	}
	function popcount(v,    c) {
		c = 0
		while (v > 0) { c += (v % 2); v = int(v / 2) }
		return c
	}
	BEGIN {
		ni = split(ip, a, ".")
		if (ni != 4) { print "192.168.1.0/24"; exit }
		if (mask ~ /^[0-9]+$/) {
			pfx = int(mask)
			if (pfx < 0 || pfx > 32) pfx = 24
			rem = pfx
			for (i = 1; i <= 4; i++) {
				if (rem >= 8) { m[i] = 255; rem -= 8 }
				else if (rem > 0) { m[i] = 256 - (2 ^ (8 - rem)); rem = 0 }
				else { m[i] = 0 }
			}
		} else {
			nm = split(mask, m, ".")
			if (nm != 4) { m[1]=255; m[2]=255; m[3]=255; m[4]=0 }
			pfx = popcount(int(m[1])) + popcount(int(m[2])) + popcount(int(m[3])) + popcount(int(m[4]))
		}
		printf "%d.%d.%d.%d/%d\n",
			bitand(int(a[1]), int(m[1])),
			bitand(int(a[2]), int(m[2])),
			bitand(int(a[3]), int(m[3])),
			bitand(int(a[4]), int(m[4])),
			pfx
	}'
}

# --- Argument Parsing ---

while [ "$#" -gt 0 ]; do
	case "$1" in
		--non-interactive|-y)
			NON_INTERACTIVE=1
			shift
			;;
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
		--profile)
			[ "$#" -ge 2 ] || die "Missing value for --profile"
			PROFILE="$2"
			PROFILE_EXPLICIT=1
			shift 2
			;;
		--https-mode)
			[ "$#" -ge 2 ] || die "Missing value for --https-mode"
			HTTPS_MODE="$2"
			HTTPS_MODE_EXPLICIT=1
			shift 2
			;;
		--panel-port)
			[ "$#" -ge 2 ] || die "Missing value for --panel-port"
			PANEL_PORT="$2"
			shift 2
			;;
		--domain)
			[ "$#" -ge 2 ] || die "Missing value for --domain"
			PANEL_DOMAIN=$(printf '%s' "$2" | tr 'A-Z' 'a-z')
			shift 2
			;;
		--www-redirect)
			WWW_REDIRECT=1
			shift
			;;
		--luci-domain)
			[ "$#" -ge 2 ] || die "Missing value for --luci-domain"
			LUCI_DOMAIN=$(printf '%s' "$2" | tr 'A-Z' 'a-z')
			shift 2
			;;
		--luci-url)
			[ "$#" -ge 2 ] || die "Missing value for --luci-url"
			LUCI_URL="$2"
			shift 2
			;;
		--acme-email)
			[ "$#" -ge 2 ] || die "Missing value for --acme-email"
			ACME_EMAIL="$2"
			shift 2
			;;
		--brand)
			[ "$#" -ge 2 ] || die "Missing value for --brand"
			BRAND_NAME="$2"
			shift 2
			;;
		--lan-ip)
			[ "$#" -ge 2 ] || die "Missing value for --lan-ip"
			LAN_IP="$2"
			shift 2
			;;
		--lan-cidr)
			[ "$#" -ge 2 ] || die "Missing value for --lan-cidr"
			LAN_CIDR="$2"
			shift 2
			;;
		--lan-iface)
			[ "$#" -ge 2 ] || die "Missing value for --lan-iface"
			LAN_IFACE="$2"
			shift 2
			;;
		--wan-iface)
			[ "$#" -ge 2 ] || die "Missing value for --wan-iface"
			WAN_IFACE="$2"
			shift 2
			;;
		--wan-dev)
			[ "$#" -ge 2 ] || die "Missing value for --wan-dev"
			WAN_DEV="$2"
			shift 2
			;;
		--password)
			[ "$#" -ge 2 ] || die "Missing value for --password"
			PASSWORD="$2"
			shift 2
			;;
		--password-file)
			[ "$#" -ge 2 ] || die "Missing value for --password-file"
			PASSWORD_FILE="$2"
			shift 2
			;;
		--pkg-mgr)
			[ "$#" -ge 2 ] || die "Missing value for --pkg-mgr"
			PKG_MGR="$2"
			shift 2
			;;
		--skip-pkg)
			SKIP_PKG=1
			shift
			;;
		--skip-services)
			SKIP_SERVICES=1
			shift
			;;
		--force)
			FORCE=1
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

# Normalize DESTDIR
if [ "$DESTDIR" = "/" ]; then
	DESTDIR=""
elif [ -n "$DESTDIR" ]; then
	DESTDIR=$(printf '%s' "$DESTDIR" | sed 's:/*$::')
	SKIP_SERVICES=1
fi

# Verify repo assets exist
[ -d "${REPO_DIR}/backend/lib/routerctl" ] || die "Missing ${REPO_DIR}/backend/lib/routerctl"
[ -d "${REPO_DIR}/system/nginx" ]          || die "Missing ${REPO_DIR}/system/nginx"
[ -d "${REPO_DIR}/templates" ]             || die "Missing ${REPO_DIR}/templates"
[ -d "${REPO_DIR}/web" ]                   || die "Missing ${REPO_DIR}/web (build frontend first: python3 frontend/build.py --sync-web)"

# Read password file if provided
if [ -n "$PASSWORD_FILE" ]; then
	[ -r "$PASSWORD_FILE" ] || die "Cannot read --password-file: $PASSWORD_FILE"
	IFS= read -r PASSWORD < "$PASSWORD_FILE" || true
	PASSWORD=$(printf '%s' "$PASSWORD" | tr -d '\r\n')
fi

# --- Host & Network Auto-Detection ---

detect_system() {
	HOST_ARCH=$(uname -m 2>/dev/null || printf 'unknown')
	if [ -r /etc/openwrt_release ]; then
		OPENWRT_RELEASE=$(awk -F"'" '/^DISTRIB_RELEASE=/{print $2; exit}' /etc/openwrt_release 2>/dev/null || printf 'unknown')
	fi
	if [ -r /proc/meminfo ]; then
		RAM_TOTAL_MB=$(awk '/^MemTotal:/{printf "%d", int($2/1024); exit}' /proc/meminfo 2>/dev/null || printf '0')
		RAM_AVAIL_MB=$(awk '
			/^MemAvailable:/ { avail=$2 }
			/^MemFree:/      { free=$2 }
			/^Buffers:/      { buf=$2 }
			/^Cached:/       { cached=$2 }
			END {
				if (avail > 0) printf "%d", int(avail/1024)
				else printf "%d", int((free + buf + cached)/1024)
			}
		' /proc/meminfo 2>/dev/null || printf '0')
	fi
	if [ -r /proc/swaps ] && grep -q 'zram' /proc/swaps 2>/dev/null; then
		HAS_ZRAM=1
	elif [ -d /sys/block/zram0 ]; then
		HAS_ZRAM=1
	fi
	if [ -d /overlay ]; then
		FLASH_FREE_MB=$(df -k /overlay 2>/dev/null | awk 'NR==2{printf "%d", int($4/1024)}')
	else
		FLASH_FREE_MB=$(df -k / 2>/dev/null | awk 'NR==2{printf "%d", int($4/1024)}')
	fi
	[ -n "$FLASH_FREE_MB" ] || FLASH_FREE_MB=0

	if [ "$PKG_MGR" = "auto" ]; then
		if command -v apk >/dev/null 2>&1; then
			PKG_MGR="apk"
		elif command -v opkg >/dev/null 2>&1; then
			PKG_MGR="opkg"
		else
			PKG_MGR="none"
		fi
	fi
}

detect_network() {
	if [ -z "$LAN_IFACE" ]; then
		if [ -z "$DESTDIR" ] && command -v uci >/dev/null 2>&1; then
			LAN_IFACE=$(uci -q get network.lan.device 2>/dev/null || uci -q get network.lan.ifname 2>/dev/null || true)
		fi
		is_valid_iface "$LAN_IFACE" || LAN_IFACE="br-lan"
	fi

	if [ -z "$LAN_IP" ]; then
		if [ -z "$DESTDIR" ] && command -v uci >/dev/null 2>&1; then
			LAN_IP=$(uci -q get network.lan.ipaddr 2>/dev/null | cut -d/ -f1 || true)
		fi
		if [ -z "$DESTDIR" ] && ! is_valid_ipv4 "$LAN_IP" && command -v ip >/dev/null 2>&1; then
			LAN_IP=$(ip -4 addr show dev "$LAN_IFACE" 2>/dev/null | awk '/inet /{split($2,a,"/"); print a[1]; exit}' || true)
		fi
		is_valid_ipv4 "$LAN_IP" || LAN_IP="192.168.1.1"
	fi

	if [ -z "$LAN_CIDR" ]; then
		_nm="255.255.255.0"
		if [ -z "$DESTDIR" ] && command -v uci >/dev/null 2>&1; then
			_raw_ip=$(uci -q get network.lan.ipaddr 2>/dev/null || true)
			case "$_raw_ip" in
				*/*) _nm="${_raw_ip#*/}" ;;
				*)
					_uci_nm=$(uci -q get network.lan.netmask 2>/dev/null || true)
					[ -n "$_uci_nm" ] && _nm="$_uci_nm"
					;;
			esac
		fi
		LAN_CIDR=$(compute_cidr "$LAN_IP" "$_nm")
	fi

	if [ -z "$WAN_IFACE" ]; then
		WAN_IFACE="wan"
	fi

	if [ -z "$WAN_DEV" ] && [ -z "$DESTDIR" ]; then
		if command -v ubus >/dev/null 2>&1 && command -v jsonfilter >/dev/null 2>&1; then
			_wjson=$(ubus call "network.interface.${WAN_IFACE}" status 2>/dev/null || true)
			if [ -n "$_wjson" ]; then
				WAN_DEV=$(printf '%s' "$_wjson" | jsonfilter -e '@.l3_device' 2>/dev/null || true)
				[ -n "$WAN_DEV" ] || WAN_DEV=$(printf '%s' "$_wjson" | jsonfilter -e '@.device' 2>/dev/null || true)
			fi
		fi
		if [ -z "$WAN_DEV" ] && command -v uci >/dev/null 2>&1; then
			WAN_DEV=$(uci -q get "network.${WAN_IFACE}.device" 2>/dev/null || uci -q get "network.${WAN_IFACE}.ifname" 2>/dev/null || true)
		fi
	fi
}

recommend_profile() {
	if [ -n "$DESTDIR" ] || [ "$RAM_TOTAL_MB" -eq 0 ]; then
		printf 'standard\n'
		return 0
	fi
	if [ "$RAM_TOTAL_MB" -ge 192 ] && [ "$FLASH_FREE_MB" -ge 14 ]; then
		printf 'standard\n'
	else
		printf 'minimal\n'
	fi
}

# --- Interactive Wizard ---

prompt_line() {
	_pl_msg="$1"
	_pl_def="$2"
	if [ -n "$_pl_def" ]; then
		printf '%s [%s]: ' "$_pl_msg" "$_pl_def" >&2
	else
		printf '%s: ' "$_pl_msg" >&2
	fi
	IFS= read -r _pl_ans || _pl_ans=""
	if [ -z "$_pl_ans" ]; then
		printf '%s\n' "$_pl_def"
	else
		printf '%s\n' "$_pl_ans"
	fi
}

prompt_secret() {
	_ps_msg="$1"
	_ps_val=""
	printf '%s: ' "$_ps_msg" >&2
	stty -echo 2>/dev/null || true
	IFS= read -r _ps_val || _ps_val=""
	stty echo 2>/dev/null || true
	printf '\n' >&2
	printf '%s' "$_ps_val"
}

run_wizard() {
	_rec=$(recommend_profile)
	log_info "Detected: OpenWrt=${OPENWRT_RELEASE} arch=${HOST_ARCH} RAM=${RAM_TOTAL_MB}MiB (avail ${RAM_AVAIL_MB}MiB) FlashFree=${FLASH_FREE_MB}MiB ZRAM=${HAS_ZRAM} pkg=${PKG_MGR}"

	if [ "$PROFILE_EXPLICIT" -eq 0 ]; then
		PROFILE=$(prompt_line "Resource profile (minimal / standard / full)" "$_rec")
	fi

	if [ "$HTTPS_MODE_EXPLICIT" -eq 0 ]; then
		HTTPS_MODE=$(prompt_line "HTTPS mode (lan-selfsigned / domain-acme)" "lan-selfsigned")
	fi

	if [ "$HTTPS_MODE" = "domain-acme" ]; then
		[ -n "$PANEL_DOMAIN" ] || PANEL_DOMAIN=$(prompt_line "Panel HTTPS domain (e.g. panel.example.com)" "")
		PANEL_DOMAIN=$(printf '%s' "$PANEL_DOMAIN" | tr 'A-Z' 'a-z')
		if [ "$WWW_REDIRECT" -eq 0 ]; then
			_wr=$(prompt_line "Enable www.${PANEL_DOMAIN} -> ${PANEL_DOMAIN} redirect? (y/N)" "n")
			case "$_wr" in y|Y|yes|YES) WWW_REDIRECT=1 ;; esac
		fi
		[ -n "$LUCI_DOMAIN" ] || LUCI_DOMAIN=$(prompt_line "Optional LuCI HTTPS domain (leave empty to keep LAN-only LuCI)" "")
		LUCI_DOMAIN=$(printf '%s' "$LUCI_DOMAIN" | tr 'A-Z' 'a-z')
		[ -n "$ACME_EMAIL" ] || ACME_EMAIL=$(prompt_line "Optional ACME email (e.g. admin@example.com)" "")
		[ -n "$PANEL_PORT" ] || PANEL_PORT=$(prompt_line "Panel HTTPS port" "443")
	else
		[ -n "$PANEL_PORT" ] || PANEL_PORT=$(prompt_line "Panel LAN HTTPS port (8443 keeps LuCI :80/:443 untouched)" "8443")
	fi

	BRAND_NAME=$(prompt_line "Panel brand name" "$BRAND_NAME")
	LAN_IP=$(prompt_line "Router LAN IPv4" "$LAN_IP")
	LAN_CIDR=$(prompt_line "Router LAN CIDR" "$LAN_CIDR")
	LAN_IFACE=$(prompt_line "Router LAN interface" "$LAN_IFACE")
	WAN_IFACE=$(prompt_line "OpenWrt WAN logical interface" "$WAN_IFACE")

	if [ ! -f "${DESTDIR}/etc/routerctl/auth.json" ] && [ -z "$PASSWORD" ]; then
		while :; do
			_p1=$(prompt_secret "Set panel admin password (8-256 chars)")
			if ! is_valid_password "$_p1"; then
				log_warn "Password must be 8-256 chars without line breaks."
				continue
			fi
			_p2=$(prompt_secret "Confirm panel admin password")
			if [ "$_p1" = "$_p2" ]; then
				PASSWORD="$_p1"
				_p1=""
				_p2=""
				break
			fi
			log_warn "Passwords did not match. Try again."
		done
	fi
}

# --- Resource Preflight ---

check_resources() {
	if [ -n "$DESTDIR" ]; then
		log_info "Sandbox DESTDIR mode (${DESTDIR}): skipping live RAM/Flash preflight."
		return 0
	fi
	if [ "$RAM_TOTAL_MB" -eq 0 ]; then
		log_warn "Unable to read /proc/meminfo; skipping RAM check."
		return 0
	fi

	_min_ram=96
	_min_avail=24
	_min_flash=6
	case "$PROFILE" in
		minimal)
			_min_ram=96; _min_avail=24; _min_flash=6
			;;
		standard)
			_min_ram=192; _min_avail=24; _min_flash=14
			;;
		full)
			_min_ram=220; _min_avail=24; _min_flash=28
			;;
	esac

	_fail=0
	if [ "$RAM_TOTAL_MB" -lt "$_min_ram" ]; then
		log_warn "Profile '${PROFILE}' recommends >= ${_min_ram} MiB total RAM (detected: ${RAM_TOTAL_MB} MiB)."
		_fail=1
	fi
	if [ "$RAM_AVAIL_MB" -gt 0 ] && [ "$RAM_AVAIL_MB" -lt "$_min_avail" ]; then
		log_warn "Low available RAM: ${RAM_AVAIL_MB} MiB free (minimum recommended: ${_min_avail} MiB)."
		_fail=1
	fi
	if [ "$FLASH_FREE_MB" -lt "$_min_flash" ]; then
		log_warn "Profile '${PROFILE}' requires >= ${_min_flash} MiB free /overlay Flash (detected: ${FLASH_FREE_MB} MiB)."
		_fail=1
	fi
	if [ "$PROFILE" = "full" ] && [ "$HAS_ZRAM" -eq 0 ]; then
		log_warn "Profile 'full' enables OpenFlux (GOMEMLIMIT=40MiB); enabling zram-swap is strongly recommended."
	fi
	if [ "$_fail" -eq 1 ] && [ "$FORCE" -eq 0 ]; then
		die "Insufficient RAM/Flash for profile '${PROFILE}'. Choose --profile minimal or pass --force to override."
	fi
}

# --- Package Installation ---

install_packages() {
	if [ "$SKIP_PKG" -eq 1 ] || [ -n "$DESTDIR" ]; then
		log_info "Skipping OS package installation (--skip-pkg or --destdir)."
		return 0
	fi

	_base_pkgs="ucode ucode-mod-fs ucode-mod-uci ucode-mod-ubus ucode-mod-uloop ucode-mod-digest ucode-mod-socket ucode-mod-log uhttpd openssl-util curl ca-bundle sing-box kmod-nft-tproxy kmod-nft-socket ip-full etherwake"
	if [ "$HTTPS_MODE" = "domain-acme" ]; then
		_base_pkgs="${_base_pkgs} uacme"
	fi

	case "$PKG_MGR" in
		apk)
			log_info "Installing base packages via apk..."
			apk update || die "apk update failed"
			# Try nginx-ssl first, fall back to nginx-ssl-util if renamed
			if ! apk add --no-cache nginx-ssl >/dev/null 2>&1; then
				apk add --no-cache nginx-ssl-util || die "Failed to install nginx-ssl / nginx-ssl-util via apk"
			fi
			# shellcheck disable=SC2086
			apk add --no-cache $_base_pkgs || die "apk add base packages failed"
			# Optional fast netlink neighbor table module (devices.uc falls back to `ip neigh` if absent)
			apk add --no-cache ucode-mod-rtnl >/dev/null 2>&1 || true
			;;
		opkg)
			log_info "Installing base packages via opkg..."
			opkg update || die "opkg update failed"
			if ! opkg install nginx-ssl >/dev/null 2>&1; then
				opkg install nginx-ssl-util || die "Failed to install nginx-ssl / nginx-ssl-util via opkg"
			fi
			# shellcheck disable=SC2086
			opkg install $_base_pkgs || die "opkg install base packages failed"
			# Optional fast netlink neighbor table module (devices.uc falls back to `ip neigh` if absent)
			opkg install ucode-mod-rtnl >/dev/null 2>&1 || true
			;;
		*)
			log_warn "No supported package manager (apk/opkg) found; assuming dependencies are pre-installed."
			;;
	esac
}

# --- Backup Existing Config (First Install Only) ---

backup_existing_configs() {
	_bkp="${DESTDIR}/etc/routerctl/install-backup.tar.gz"
	if [ -f "$_bkp" ]; then
		log_info "Existing pre-install backup preserved: ${_bkp}"
		return 0
	fi
	if [ -f "${DESTDIR}/etc/routerctl/config.json" ]; then
		log_info "Existing installation detected without prior backup; skipping backup overwrite."
		return 0
	fi

	_root="${DESTDIR:-/}"
	_files=""
	for _rel in \
		etc/nginx/nginx.conf \
		etc/nginx/conf.d/sec-panel.inc \
		etc/nginx/conf.d/sec-luci.inc \
		etc/config/nginx \
		etc/config/uhttpd \
		etc/config/dhcp \
		etc/config/firewall \
		etc/crontabs/root \
		etc/nftables.d/25-panel-guard.nft
	do
		if [ -f "${DESTDIR}/${_rel}" ]; then
			_files="${_files} ${_rel}"
		fi
	done

	if [ -n "$_files" ]; then
		(
			umask 077
			# shellcheck disable=SC2086
			tar -czf "${_bkp}.tmp.$$" -C "$_root" $_files
			chmod 600 "${_bkp}.tmp.$$"
			mv -f "${_bkp}.tmp.$$" "$_bkp"
		) || { rm -f "${_bkp}.tmp.$$"; die "Failed to create pre-install backup ${_bkp}"; }
		log_info "Saved pre-install backup (0600): ${_bkp}"
	else
		log_info "No pre-existing nginx/uhttpd/cron files to back up (fresh target)."
	fi
}

# --- Secret & Auth & TLS Helpers ---

ensure_clash_secret() {
	_cs="${DESTDIR}/etc/routerctl/clash.secret"
	if [ -s "$_cs" ]; then
		chmod 600 "$_cs" 2>/dev/null || true
		log_info "Preserving existing clash.secret"
		return 0
	fi
	_sec=""
	if command -v openssl >/dev/null 2>&1; then
		_sec=$(openssl rand -hex 16 2>/dev/null | tr -dc '0-9a-f' | cut -c1-32 || true)
	fi
	if [ "${#_sec}" -ne 32 ] && [ -r /dev/urandom ]; then
		_sec=$(od -An -tx1 -N16 /dev/urandom 2>/dev/null | tr -d ' \n\r\t' | tr 'A-F' 'a-f' | cut -c1-32 || true)
	fi
	[ "${#_sec}" -eq 32 ] || die "Failed to generate 32-hex clash.secret"
	(
		umask 077
		printf '%s' "$_sec" > "${_cs}.tmp.$$"
		chmod 600 "${_cs}.tmp.$$"
		mv -f "${_cs}.tmp.$$" "$_cs"
	) || { rm -f "${_cs}.tmp.$$"; die "Failed to write ${_cs}"; }
	log_info "Generated clash.secret (0600)"
}

ensure_auth_json() {
	_af="${DESTDIR}/etc/routerctl/auth.json"
	if [ -s "$_af" ]; then
		chmod 600 "$_af" 2>/dev/null || true
		log_info "Preserving existing auth.json"
		return 0
	fi
	[ -n "$PASSWORD" ] || die "Initial install requires --password or --password-file (auth.json missing)"
	is_valid_password "$PASSWORD" || die "Password must be 8-256 characters with no CR/LF"
	command -v openssl >/dev/null 2>&1 || die "openssl is required to generate sha512-crypt auth.json"

	_salt=$(openssl rand -base64 24 2>/dev/null | tr '+=' './' | tr -dc './0-9A-Za-z' | cut -c1-16 || true)
	[ "${#_salt}" -eq 16 ] || die "Failed to generate crypt salt"

	_salt_arg="rounds=50000\$${_salt}"
	_hash=$(printf '%s\n' "$PASSWORD" | openssl passwd -6 -quiet -salt "$_salt_arg" -stdin 2>/dev/null || true)
	if [ -z "$_hash" ]; then
		_hash=$(printf '%s\n' "$PASSWORD" | openssl passwd -6 -salt "$_salt_arg" -stdin 2>/dev/null || true)
	fi
	case "$_hash" in
		"\$6\$rounds=50000\$${_salt}\$"*) ;;
		*) die "openssl passwd -6 failed to produce a valid sha512-crypt hash" ;;
	esac
	[ "${#_hash}" -ge 100 ] || die "Generated sha512-crypt hash has unexpected length"

	(
		umask 077
		printf '{"kdf":"sha512-crypt","rounds":50000,"salt":"%s","hash":"%s"}\n' "$_salt" "$_hash" > "${_af}.tmp.$$"
		chmod 600 "${_af}.tmp.$$"
		mv -f "${_af}.tmp.$$" "$_af"
	) || { rm -f "${_af}.tmp.$$"; die "Failed to write ${_af}"; }
	log_info "Created auth.json (sha512-crypt, 50000 rounds, 0600)"
}

ensure_luci_htpasswd() {
	[ "$HTTPS_MODE" = "domain-acme" ] && [ -n "$LUCI_DOMAIN" ] || return 0
	_ht="${DESTDIR}/etc/nginx/.htpasswd"
	if [ -s "$_ht" ]; then
		log_info "Preserving existing /etc/nginx/.htpasswd"
		return 0
	fi
	[ -n "$PASSWORD" ] || {
		log_warn "LuCI domain enabled without initial password; create /etc/nginx/.htpasswd manually for WAN LuCI access."
		return 0
	}
	command -v openssl >/dev/null 2>&1 || return 0
	_apr=$(printf '%s\n' "$PASSWORD" | openssl passwd -apr1 -stdin 2>/dev/null || true)
	[ -n "$_apr" ] || return 0
	mkdir -p "${DESTDIR}/etc/nginx"
	(
		umask 077
		printf 'admin:%s\n' "$_apr" > "${_ht}.tmp.$$"
		chmod 640 "${_ht}.tmp.$$"
		mv -f "${_ht}.tmp.$$" "$_ht"
	) || { rm -f "${_ht}.tmp.$$"; return 1; }
	if [ -z "$DESTDIR" ] && grep -q '^nogroup:' /etc/group 2>/dev/null; then
		chown root:nogroup "$_ht" 2>/dev/null || true
	fi
	log_info "Initialized /etc/nginx/.htpasswd (user: admin) for WAN LuCI Basic Auth"
}

ensure_tls_cert() {
	_cert="${DESTDIR}/etc/routerctl/cert.pem"
	_key="${DESTDIR}/etc/routerctl/key.pem"
	if [ -s "$_cert" ] && [ -s "$_key" ]; then
		chmod 644 "$_cert" 2>/dev/null || true
		chmod 600 "$_key" 2>/dev/null || true
		log_info "Preserving existing TLS certificate and private key"
		return 0
	fi
	command -v openssl >/dev/null 2>&1 || die "openssl is required to generate ECDSA self-signed TLS certificate"

	if [ "$HTTPS_MODE" = "domain-acme" ]; then
		_cn="$PANEL_DOMAIN"
		_san="DNS:${PANEL_DOMAIN}"
		[ "$WWW_REDIRECT" -eq 1 ] && _san="${_san},DNS:www.${PANEL_DOMAIN}"
		[ -n "$LUCI_DOMAIN" ] && _san="${_san},DNS:${LUCI_DOMAIN}"
		_san="${_san},IP:${LAN_IP}"
		_days=365
	else
		_cn="routerctl.local"
		_san="IP:${LAN_IP},DNS:routerctl.local"
		_days=3650
	fi

	_cnf="${DESTDIR}/etc/routerctl/.openssl-req.$$.cnf"
	_key_tmp="${_key}.tmp.$$"
	_cert_tmp="${_cert}.tmp.$$"
	(
		umask 077
		cat > "$_cnf" <<EOF
[req]
distinguished_name = req_dn
x509_extensions = v3_req
prompt = no

[req_dn]
CN = ${_cn}

[v3_req]
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = ${_san}
EOF
		openssl ecparam -name prime256v1 -genkey -noout -out "$_key_tmp" 2>/dev/null
		chmod 600 "$_key_tmp"
		openssl req -new -x509 -sha256 -key "$_key_tmp" -out "$_cert_tmp" -days "$_days" -config "$_cnf" -extensions v3_req 2>/dev/null
		chmod 644 "$_cert_tmp"
		mv -f "$_key_tmp" "$_key"
		mv -f "$_cert_tmp" "$_cert"
	) || {
		rm -f "$_cnf" "$_key_tmp" "$_cert_tmp"
		die "Failed to generate ECDSA P-256 TLS certificate"
	}
	rm -f "$_cnf"
	log_info "Generated ECDSA P-256 certificate (SAN: ${_san}, ${_days}d)"
}

# --- Config, Templates, and File Installation ---

write_config_json() {
	_cfg="${DESTDIR}/etc/routerctl/config.json"
	_www_bool="false"
	[ "$WWW_REDIRECT" -eq 1 ] && _www_bool="true"
	_f_zap="false"; _f_tgws="false"; _f_of="false"
	case "$PROFILE" in
		standard) _f_zap="true"; _f_tgws="true" ;;
		full)     _f_zap="true"; _f_tgws="true"; _f_of="true" ;;
	esac

	_j_brand=$(json_escape "$BRAND_NAME")
	_j_prof=$(json_escape "$PROFILE")
	_j_mode=$(json_escape "$HTTPS_MODE")
	_j_pdom=$(json_escape "$PANEL_DOMAIN")
	_j_ldom=$(json_escape "$LUCI_DOMAIN")
	_j_lurl=$(json_escape "$LUCI_URL")
	_j_lip=$(json_escape "$LAN_IP")
	_j_lcidr=$(json_escape "$LAN_CIDR")
	_j_lif=$(json_escape "$LAN_IFACE")
	_j_wif=$(json_escape "$WAN_IFACE")
	_j_wdev=$(json_escape "$WAN_DEV")
	_j_email=$(json_escape "$ACME_EMAIL")

	_tmp="${_cfg}.tmp.$$"
	cat > "$_tmp" <<EOF
{
  "brand_name": "${_j_brand}",
  "profile": "${_j_prof}",
  "https_mode": "${_j_mode}",
  "panel_domain": "${_j_pdom}",
  "www_redirect": ${_www_bool},
  "luci_domain": "${_j_ldom}",
  "luci_url": "${_j_lurl}",
  "panel_port": ${PANEL_PORT},
  "lan_ip": "${_j_lip}",
  "lan_cidr": "${_j_lcidr}",
  "lan_iface": "${_j_lif}",
  "wan_iface": "${_j_wif}",
  "wan_dev": "${_j_wdev}",
  "acme_email": "${_j_email}",
  "ignore_macs": [],
  "features": {
    "zapret": ${_f_zap},
    "tgws": ${_f_tgws},
    "openflux": ${_f_of}
  }
}
EOF
	chmod 644 "$_tmp"
	mv -f "$_tmp" "$_cfg"
	log_info "Wrote ${_cfg} (0644)"
}

install_default_data_files() {
	mkdir -p "${DESTDIR}/etc/routerctl/lists"
	chmod 755 "${DESTDIR}/etc/routerctl/lists"

	for _pair in \
		"state.default.json:state.json" \
		"route-groups.default.json:route-groups.json" \
		"zapret-groups.default.json:zapret-groups.json"
	do
		_src="${REPO_DIR}/templates/${_pair%%:*}"
		_dst="${DESTDIR}/etc/routerctl/${_pair#*:}"
		if [ ! -f "$_dst" ] && [ -f "$_src" ]; then
			(
				umask 077
				cp "$_src" "${_dst}.tmp.$$"
				chmod 600 "${_dst}.tmp.$$"
				mv -f "${_dst}.tmp.$$" "$_dst"
			) || { rm -f "${_dst}.tmp.$$"; die "Failed to install ${_dst}"; }
			log_info "Initialized ${_dst} from template (0600)"
		elif [ -f "$_dst" ]; then
			log_info "Preserving existing ${_dst}"
		fi
	done
}

install_code_and_web() {
	# Backend library
	mkdir -p "${DESTDIR}/usr/lib/routerctl"
	cp -R "${REPO_DIR}/backend/lib/routerctl/." "${DESTDIR}/usr/lib/routerctl/"
	find "${DESTDIR}/usr/lib/routerctl" -type d -exec chmod 755 {} +
	find "${DESTDIR}/usr/lib/routerctl" -type f -exec chmod 644 {} +
	if [ -f "${DESTDIR}/usr/lib/routerctl/acme-hook.sh" ]; then
		chmod 700 "${DESTDIR}/usr/lib/routerctl/acme-hook.sh"
	fi

	# CLI binaries
	mkdir -p "${DESTDIR}/usr/bin"
	cp "${REPO_DIR}/backend/bin/routerctl" "${DESTDIR}/usr/bin/routerctl"
	cp "${REPO_DIR}/backend/bin/routerctl-ssl" "${DESTDIR}/usr/bin/routerctl-ssl"
	chmod 755 "${DESTDIR}/usr/bin/routerctl" "${DESTDIR}/usr/bin/routerctl-ssl"

	# Web UI + CGI API entrypoint
	mkdir -p "${DESTDIR}/www-panel/cgi-bin"
	cp -R "${REPO_DIR}/web/." "${DESTDIR}/www-panel/"
	find "${DESTDIR}/www-panel" -type d -exec chmod 755 {} +
	find "${DESTDIR}/www-panel" -type f -exec chmod 644 {} +
	cp "${REPO_DIR}/backend/cgi-bin/api" "${DESTDIR}/www-panel/cgi-bin/api"
	chmod 755 "${DESTDIR}/www-panel/cgi-bin/api"
	log_info "Installed backend (/usr/lib/routerctl, /usr/bin/routerctl*) and web UI (/www-panel)"
}

install_system_scripts() {
	# Init scripts
	mkdir -p "${DESTDIR}/etc/init.d"
	for _s in routerctl-fw vpn-router tg-ws-proxy openflux; do
		cp "${REPO_DIR}/system/init.d/${_s}" "${DESTDIR}/etc/init.d/${_s}"
		chmod 755 "${DESTDIR}/etc/init.d/${_s}"
	done

	# Hotplug WAN DNS watcher
	mkdir -p "${DESTDIR}/etc/hotplug.d/iface"
	cp "${REPO_DIR}/system/hotplug.d/90-routerctl-wan" "${DESTDIR}/etc/hotplug.d/iface/90-routerctl-wan"
	chmod 755 "${DESTDIR}/etc/hotplug.d/iface/90-routerctl-wan"

	# nftables helper + optional WAN panel guard
	mkdir -p "${DESTDIR}/etc/nftables.d"
	if [ ! -f "${DESTDIR}/etc/nftables.d/10-custom-filter-chains.nft" ]; then
		cp "${REPO_DIR}/system/nftables.d/10-custom-filter-chains.nft" "${DESTDIR}/etc/nftables.d/10-custom-filter-chains.nft"
		chmod 644 "${DESTDIR}/etc/nftables.d/10-custom-filter-chains.nft"
	fi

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
		log_info "Rendered WAN panel guard: ${_guard_dst} (dev=${_eff_wan_dev}, port=${PANEL_PORT})"
	else
		rm -f "$_guard_dst"
	fi
}

render_nginx_config() {
	mkdir -p "${DESTDIR}/etc/nginx/conf.d"
	cp "${REPO_DIR}/system/nginx/sec-panel.inc" "${DESTDIR}/etc/nginx/conf.d/sec-panel.inc"
	cp "${REPO_DIR}/system/nginx/sec-luci.inc"  "${DESTDIR}/etc/nginx/conf.d/sec-luci.inc"
	chmod 644 "${DESTDIR}/etc/nginx/conf.d/sec-panel.inc" "${DESTDIR}/etc/nginx/conf.d/sec-luci.inc"

	_ng_dst="${DESTDIR}/etc/nginx/nginx.conf"
	if [ "$HTTPS_MODE" = "lan-selfsigned" ]; then
		(
			export TPL_LAN_IP="$LAN_IP"
			export TPL_LAN_CIDR="$LAN_CIDR"
			export TPL_PANEL_PORT="$PANEL_PORT"
			render_template "${REPO_DIR}/system/nginx/nginx-lan.conf.tpl" "$_ng_dst" LAN_IP LAN_CIDR PANEL_PORT
		) || die "Failed to render ${_ng_dst} (lan-selfsigned)"
	else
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
	log_info "Rendered ${_ng_dst} (mode=${HTTPS_MODE})"
}

configure_uhttpd() {
	mkdir -p "${DESTDIR}/etc/config"
	if [ -z "$DESTDIR" ] && command -v uci >/dev/null 2>&1; then
		uci -q delete uhttpd.panel || true
		uci set uhttpd.panel=uhttpd
		uci set uhttpd.panel.home='/www-panel'
		uci set uhttpd.panel.cgi_prefix='/cgi-bin'
		uci set uhttpd.panel.cert='/etc/routerctl/cert.pem'
		uci set uhttpd.panel.key='/etc/routerctl/key.pem'
		uci set uhttpd.panel.rfc1918_filter='0'
		uci set uhttpd.panel.max_requests='4'
		uci set uhttpd.panel.max_connections='64'
		uci set uhttpd.panel.script_timeout='60'
		uci set uhttpd.panel.network_timeout='30'
		uci set uhttpd.panel.http_keepalive='20'
		uci set uhttpd.panel.tcp_keepalive='1'
		uci set uhttpd.panel.no_dirlists='1'
		uci set uhttpd.panel.no_symlinks='1'
		uci add_list uhttpd.panel.listen_http='127.0.0.1:8082'

		if [ "$HTTPS_MODE" = "domain-acme" ]; then
			if uci -q get uhttpd.main >/dev/null 2>&1; then
				uci -q delete uhttpd.main.listen_http || true
				uci -q delete uhttpd.main.listen_https || true
				uci set uhttpd.main.redirect_https='0'
				uci add_list uhttpd.main.listen_http='127.0.0.1:8081'
			fi
		else
			# If switching back from domain-acme -> lan-selfsigned, restore uhttpd.main LAN :80 binding
			if uci -q get uhttpd.main >/dev/null 2>&1; then
				_cur_http=$(uci -q get uhttpd.main.listen_http 2>/dev/null || true)
				if [ "$_cur_http" = "127.0.0.1:8081" ]; then
					uci -q delete uhttpd.main.listen_http || true
					uci add_list uhttpd.main.listen_http='0.0.0.0:80'
					uci add_list uhttpd.main.listen_http='[::]:80'
					log_info "Restored uhttpd.main LAN :80 binding for lan-selfsigned mode"
				fi
			fi
			if [ "$PANEL_PORT" = "443" ]; then
				_uh_https=$(uci -q get uhttpd.main.listen_https 2>/dev/null || true)
				if [ -n "$_uh_https" ]; then
					log_warn "uhttpd.main has listen_https (${_uh_https}); it may conflict with --panel-port 443 unless disabled."
				fi
			fi
		fi
		uci commit uhttpd || die "uci commit uhttpd failed"
		log_info "Configured uhttpd.panel on loopback 127.0.0.1:8082 via UCI"
	else
		_uh="${DESTDIR}/etc/config/uhttpd"
		_tmp="${_uh}.tmp.$$"
		if [ -f "$_uh" ]; then
			awk -v mode="$HTTPS_MODE" '
				/^# RouterCtl Panel uHTTPd/ { skip_hdr=1; next }
				skip_hdr && /^# Never expose uhttpd\.panel/ { skip_hdr=0; next }
				{ skip_hdr=0 }
				/^config uhttpd '\''panel'\''/ || /^config uhttpd "panel"/ || /^config uhttpd panel$/ { in_panel=1; in_main=0; next }
				/^config uhttpd '\''main'\''/ || /^config uhttpd "main"/ || /^config uhttpd main$/ { in_panel=0; in_main=1; main_seen=0; print; next }
				/^config / {
					if (in_main && mode == "domain-acme" && !main_seen) {
						print "\toption redirect_https '\''0'\''"
						print "\tlist listen_http '\''127.0.0.1:8081'\''"
					}
					in_panel=0; in_main=0
				}
				in_panel { next }
				in_main && mode == "domain-acme" && /^[ \t]*(list|option)[ \t]+(listen_http|listen_https|redirect_https)[ \t]/ { next }
				in_main && mode != "domain-acme" && /^[ \t]*list[ \t]+listen_http[ \t]+'\''127\.0\.0\.1:8081'\''/ {
					print "\tlist listen_http '\''0.0.0.0:80'\''"
					print "\tlist listen_http '\''[::]:80'\''"
					next
				}
				{ print }
				END {
					if (in_main && mode == "domain-acme") {
						print "\toption redirect_https '\''0'\''"
						print "\tlist listen_http '\''127.0.0.1:8081'\''"
					}
				}
			' "$_uh" > "$_tmp"
			printf '\n' >> "$_tmp"
		else
			: > "$_tmp"
		fi
		cat "${REPO_DIR}/system/uhttpd.panel.tpl" >> "$_tmp"
		chmod 644 "$_tmp"
		mv -f "$_tmp" "$_uh"
		log_info "Wrote loopback uhttpd.panel stanza into ${_uh}"
	fi
}

configure_nginx_uci() {
	mkdir -p "${DESTDIR}/etc/config"
	if [ -z "$DESTDIR" ] && command -v uci >/dev/null 2>&1; then
		if [ -f /etc/config/nginx ] || uci -q get nginx.global >/dev/null 2>&1; then
			uci set nginx.global=main
			uci set nginx.global.uci_enable='false'
			uci commit nginx || die "uci commit nginx failed"
			log_info "Disabled nginx.global.uci_enable so /etc/nginx/nginx.conf is loaded directly"
		fi
	elif [ -f "${DESTDIR}/etc/config/nginx" ]; then
		_ngc="${DESTDIR}/etc/config/nginx"
		_tmp="${_ngc}.tmp.$$"
		awk '
			BEGIN { done_opt=0; in_glob=0 }
			/^config main '\''global'\''/ || /^config main "global"/ || /^config main global$/ {
				in_glob=1; print; next
			}
			in_glob && /^config / {
				if (!done_opt) { print "\toption uci_enable '\''false'\''"; done_opt=1 }
				in_glob=0
			}
			in_glob && /^[ \t]*option[ \t]+uci_enable[ \t]/ {
				print "\toption uci_enable '\''false'\''"
				done_opt=1
				next
			}
			{ print }
			END {
				if (in_glob && !done_opt) { print "\toption uci_enable '\''false'\''" }
			}
		' "$_ngc" > "$_tmp" && chmod 644 "$_tmp" && mv -f "$_tmp" "$_ngc"
		rm -f "$_tmp"
		log_info "Set nginx.global.uci_enable='false' in ${_ngc}"
	fi
}

configure_dnsmasq() {
	mkdir -p "${DESTDIR}/etc/config"
	if [ -z "$DESTDIR" ] && command -v uci >/dev/null 2>&1; then
		if uci -q get dhcp.@dnsmasq[0] >/dev/null 2>&1; then
			uci set dhcp.@dnsmasq[0].noresolv='1'
			uci set dhcp.@dnsmasq[0].serversfile='/tmp/routerctl-dns.servers'
			uci commit dhcp || die "uci commit dhcp failed"
			log_info "Configured dhcp.@dnsmasq[0] (noresolv=1, serversfile=/tmp/routerctl-dns.servers)"
		else
			log_warn "UCI dhcp.@dnsmasq[0] not found; configure dnsmasq serversfile='/tmp/routerctl-dns.servers' manually."
		fi

		# Seed /tmp/routerctl-dns.servers so dnsmasq always starts with valid upstream DNS
		_dns_file="/tmp/routerctl-dns.servers"
		if [ ! -s "$_dns_file" ]; then
			_resolv_auto="/tmp/resolv.conf.d/resolv.conf.auto"
			_dns_tmp="${_dns_file}.tmp.$$"
			: > "$_dns_tmp"
			if [ -r "$_resolv_auto" ]; then
				awk '/^nameserver[ \t]+[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/{if($2!="127.0.0.1" && !seen[$2]++) print "server=" $2}' "$_resolv_auto" > "$_dns_tmp" 2>/dev/null || true
			fi
			if [ ! -s "$_dns_tmp" ]; then
				printf 'server=1.1.1.1\nserver=8.8.8.8\n' > "$_dns_tmp"
			fi
			chmod 644 "$_dns_tmp"
			mv -f "$_dns_tmp" "$_dns_file"
			log_info "Seeded ${_dns_file} for dnsmasq"
		fi
	elif [ -f "${DESTDIR}/etc/config/dhcp" ]; then
		_dhc="${DESTDIR}/etc/config/dhcp"
		_tmp="${_dhc}.tmp.$$"
		awk '
			BEGIN { in_dm=0; done_dm=0; has_nr=0; has_sf=0 }
			/^config dnsmasq([ \t]|$)/ && !done_dm { in_dm=1; print; next }
			in_dm && /^config / {
				if (!has_nr) print "\toption noresolv '\''1'\''"
				if (!has_sf) print "\toption serversfile '\''/tmp/routerctl-dns.servers'\''"
				in_dm=0; done_dm=1
			}
			in_dm && /^[ \t]*option[ \t]+noresolv[ \t]/ {
				print "\toption noresolv '\''1'\''"; has_nr=1; next
			}
			in_dm && /^[ \t]*option[ \t]+serversfile[ \t]/ {
				print "\toption serversfile '\''/tmp/routerctl-dns.servers'\''"; has_sf=1; next
			}
			{ print }
			END {
				if (in_dm) {
					if (!has_nr) print "\toption noresolv '\''1'\''"
					if (!has_sf) print "\toption serversfile '\''/tmp/routerctl-dns.servers'\''"
				}
			}
		' "$_dhc" > "$_tmp" && chmod 644 "$_tmp" && mv -f "$_tmp" "$_dhc"
		rm -f "$_tmp"
		log_info "Configured dnsmasq noresolv=1 & serversfile=/tmp/routerctl-dns.servers in ${_dhc}"
	fi
}

configure_firewall_wan() {
	mkdir -p "${DESTDIR}/etc/config"
	if [ -z "$DESTDIR" ] && command -v uci >/dev/null 2>&1; then
		uci -q delete firewall.panel_wan || true
		if [ "$HTTPS_MODE" = "domain-acme" ]; then
			uci set firewall.panel_wan=rule
			uci set firewall.panel_wan.name='Panel-HTTPS-WAN'
			uci set firewall.panel_wan.src='wan'
			uci set firewall.panel_wan.proto='tcp'
			uci set firewall.panel_wan.dest_port="$PANEL_PORT"
			uci set firewall.panel_wan.target='ACCEPT'
			uci set firewall.panel_wan.family='ipv4'
			uci set firewall.panel_wan.enabled='1'
			log_info "Added UCI firewall.panel_wan rule (Panel-HTTPS-WAN, WAN TCP ${PANEL_PORT})"
		fi
		uci commit firewall || die "uci commit firewall failed"
	elif [ -f "${DESTDIR}/etc/config/firewall" ] || [ "$HTTPS_MODE" = "domain-acme" ]; then
		_fwc="${DESTDIR}/etc/config/firewall"
		_tmp="${_fwc}.tmp.$$"
		if [ -f "$_fwc" ]; then
			awk '
				/^config rule '\''panel_wan'\''/ || /^config rule "panel_wan"/ || /^config rule panel_wan$/ { in_pw=1; next }
				in_pw && /^config / { in_pw=0 }
				!in_pw { print }
			' "$_fwc" > "$_tmp"
		else
			: > "$_tmp"
		fi
		if [ "$HTTPS_MODE" = "domain-acme" ]; then
			cat >> "$_tmp" <<EOF

config rule 'panel_wan'
	option name 'Panel-HTTPS-WAN'
	option src 'wan'
	option proto 'tcp'
	option dest_port '${PANEL_PORT}'
	option target 'ACCEPT'
	option family 'ipv4'
	option enabled '1'
EOF
			log_info "Added Panel-HTTPS-WAN rule (TCP ${PANEL_PORT}) to ${_fwc}"
		fi
		chmod 644 "$_tmp"
		mv -f "$_tmp" "$_fwc"
	fi
}

install_crontabs() {
	mkdir -p "${DESTDIR}/etc/crontabs"
	_ct="${DESTDIR}/etc/crontabs/root"
	_tmp="${_ct}.tmp.$$"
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
			' "$_ct" > "$_tmp"
		else
			: > "$_tmp"
		fi
		cat >> "$_tmp" <<'EOF'
* * * * * /usr/bin/routerctl watchdog
0 */12 * * * mkdir -p /var/run/routerctl && chmod 700 /var/run/routerctl && /usr/bin/routerctl sub-update >/var/run/routerctl/sub.last 2>&1
5 */12 * * * mkdir -p /var/run/routerctl && chmod 700 /var/run/routerctl && /usr/bin/routerctl smart-select >/var/run/routerctl/smart.last 2>&1
EOF
		if [ "$HTTPS_MODE" = "domain-acme" ]; then
			cat >> "$_tmp" <<'EOF'
17 4 * * * mkdir -p /var/run/routerctl && chmod 700 /var/run/routerctl && /usr/bin/routerctl-ssl renew >/var/run/routerctl/ssl.last 2>&1
0 */6 * * * nft flush set inet fw4 panel_conn 2>/dev/null
EOF
		fi
		chmod 600 "$_tmp"
		mv -f "$_tmp" "$_ct"
	) || { rm -f "$_tmp"; die "Failed to update ${_ct}"; }
	log_info "Updated cron jobs (deduplicated, 0600): ${_ct}"
}

# --- Live Router Self-Checks & Service Activation ---

activate_and_verify() {
	if [ "$SKIP_SERVICES" -eq 1 ] || [ -n "$DESTDIR" ]; then
		log_info "Skipping live self-checks and service activation (--skip-services or --destdir)."
		return 0
	fi

	# Clear stale ucode bytecode cache
	rm -rf /tmp/routerctl-bc /var/run/routerctl/bc 2>/dev/null || true

	# ucode syntax & ES-module import checks (never write uc.out in CWD)
	if command -v ucode >/dev/null 2>&1; then
		log_info "Running ucode syntax & module import checks..."
		ucode -c -o /dev/null /usr/bin/routerctl     || die "ucode -c failed on /usr/bin/routerctl"
		ucode -c -o /dev/null /www-panel/cgi-bin/api || die "ucode -c failed on /www-panel/cgi-bin/api"
		find /usr/lib/routerctl -name '*.uc' -type f | while IFS= read -r _ucf; do
			ucode -c -o /dev/null -e "import * as _m from \"${_ucf}\";" || exit 1
		done || die "ucode module import check failed in /usr/lib/routerctl"
	fi

	# nginx config test
	if command -v nginx >/dev/null 2>&1; then
		nginx -t || die "nginx -t failed on /etc/nginx/nginx.conf"
	fi

	# firewall4 check
	if command -v fw4 >/dev/null 2>&1; then
		fw4 check || die "fw4 check failed"
	fi

	# sing-box check (if config already present)
	if command -v sing-box >/dev/null 2>&1 && [ -s /etc/sing-box/config.json ]; then
		GOMEMLIMIT=36MiB GOGC=20 sing-box check --disable-color -c /etc/sing-box/config.json || \
			log_warn "sing-box check reported issues with existing /etc/sing-box/config.json"
	fi

	# Create dedicated openflux user if full profile + binary present
	if [ "$PROFILE" = "full" ] && [ -x /usr/bin/openflux ] && ! grep -q '^openflux:' /etc/passwd 2>/dev/null; then
		if command -v useradd >/dev/null 2>&1; then
			useradd -r -s /sbin/nologin openflux 2>/dev/null || true
		else
			log_warn "User 'openflux' not found in /etc/passwd; create unprivileged 'openflux' user before enabling OpenFlux."
		fi
	fi

	# Enable and restart core services
	[ -x /etc/init.d/dnsmasq ]      && /etc/init.d/dnsmasq restart
	[ -x /etc/init.d/uhttpd ]       && /etc/init.d/uhttpd restart
	[ -x /etc/init.d/nginx ]        && { /etc/init.d/nginx enable; /etc/init.d/nginx restart; }
	[ -x /etc/init.d/cron ]         && { /etc/init.d/cron enable; /etc/init.d/cron restart; }
	[ -x /etc/init.d/routerctl-fw ] && { /etc/init.d/routerctl-fw enable; /etc/init.d/routerctl-fw start; }
	[ -x /etc/init.d/vpn-router ]   && /etc/init.d/vpn-router enable
	[ -x /etc/init.d/firewall ]     && { /etc/init.d/firewall reload || log_warn "firewall reload returned non-zero"; }
	if [ "$PROFILE" != "minimal" ] && [ -x /usr/bin/tg-ws-proxy ] && [ -x /etc/init.d/tg-ws-proxy ]; then
		/etc/init.d/tg-ws-proxy enable
	fi
	if [ "$PROFILE" = "full" ] && [ -x /usr/bin/openflux ] && [ -x /etc/init.d/openflux ]; then
		/etc/init.d/openflux enable
	fi
}

print_optional_guidance() {
	if [ "$PROFILE" = "standard" ] || [ "$PROFILE" = "full" ]; then
		if [ ! -d "${DESTDIR}/opt/zapret2" ]; then
			log_info "Optional (profile=${PROFILE}): Zapret2 (/opt/zapret2) not detected. Install Zapret2 for arch '${HOST_ARCH}' to enable DPI bypass."
		fi
		if [ ! -x "${DESTDIR}/usr/bin/tg-ws-proxy" ]; then
			log_info "Optional (profile=${PROFILE}): /usr/bin/tg-ws-proxy not detected. Install tg-ws-proxy binary for arch '${HOST_ARCH}' to enable Telegram proxy."
		fi
	fi
	if [ "$PROFILE" = "full" ] && [ ! -x "${DESTDIR}/usr/bin/openflux" ]; then
		log_info "Optional (profile=full): /usr/bin/openflux not detected. Install OpenFlux binary for arch '${HOST_ARCH}' to enable Exit Node."
	fi
}

print_summary() {
	_psuf=""
	[ "$PANEL_PORT" != "443" ] && _psuf=":${PANEL_PORT}"
	if [ "$HTTPS_MODE" = "domain-acme" ]; then
		_panel_url="https://${PANEL_DOMAIN}${_psuf}/"
		if [ -n "$LUCI_URL" ]; then
			_eff_luci="$LUCI_URL"
		elif [ -n "$LUCI_DOMAIN" ]; then
			_eff_luci="https://${LUCI_DOMAIN}${_psuf}/"
		else
			_eff_luci="http://${LAN_IP}/"
		fi
	else
		_panel_url="https://${LAN_IP}${_psuf}/"
		_eff_luci="${LUCI_URL:-http://${LAN_IP}/}"
	fi

	printf '\n'
	log_info "============================================================"
	log_info "RouterCtl installation complete!"
	log_info "  Target root : ${DESTDIR:-/}"
	log_info "  Profile     : ${PROFILE}"
	log_info "  HTTPS mode  : ${HTTPS_MODE}"
	log_info "  Panel URL   : ${_panel_url}"
	log_info "  LuCI URL    : ${_eff_luci}"
	if [ "$HTTPS_MODE" = "lan-selfsigned" ]; then
		log_info "  TLS note    : Self-signed ECDSA cert (/etc/routerctl/cert.pem); accept once in browser."
	else
		log_info "  ACME note   : Once DNS A-record points to WAN IP, run: /usr/bin/routerctl-ssl issue"
	fi
	log_info "============================================================"
}

# --- Main Flow ---

detect_system
detect_network

if [ "$NON_INTERACTIVE" -eq 0 ] && [ -t 0 ] && [ -t 1 ]; then
	run_wizard
fi

# Apply defaults if unset after CLI / wizard
[ -n "$PROFILE" ]    || PROFILE=$(recommend_profile)
[ -n "$HTTPS_MODE" ] || HTTPS_MODE="lan-selfsigned"
if [ -z "$PANEL_PORT" ]; then
	if [ "$HTTPS_MODE" = "domain-acme" ]; then
		PANEL_PORT="443"
	else
		PANEL_PORT="8443"
	fi
fi

# Strict validation
case "$PROFILE" in
	minimal|standard|full) ;;
	*) die "Invalid --profile '${PROFILE}' (expected: minimal, standard, full)" ;;
esac
case "$HTTPS_MODE" in
	lan-selfsigned|domain-acme) ;;
	*) die "Invalid --https-mode '${HTTPS_MODE}' (expected: lan-selfsigned, domain-acme)" ;;
esac
is_valid_port "$PANEL_PORT"   || die "Invalid --panel-port '${PANEL_PORT}'"
is_valid_brand "$BRAND_NAME"  || die "Invalid --brand '${BRAND_NAME}'"
is_valid_ipv4 "$LAN_IP"       || die "Invalid --lan-ip '${LAN_IP}'"
is_valid_cidr "$LAN_CIDR"     || die "Invalid --lan-cidr '${LAN_CIDR}'"
is_valid_iface "$LAN_IFACE"   || die "Invalid --lan-iface '${LAN_IFACE}'"
is_valid_iface "$WAN_IFACE"   || die "Invalid --wan-iface '${WAN_IFACE}'"
[ -z "$WAN_DEV" ]   || is_valid_iface "$WAN_DEV"  || die "Invalid --wan-dev '${WAN_DEV}'"
is_valid_email "$ACME_EMAIL"  || die "Invalid --acme-email '${ACME_EMAIL}'"
is_valid_url "$LUCI_URL"      || die "Invalid --luci-url '${LUCI_URL}'"

if [ "$HTTPS_MODE" = "domain-acme" ]; then
	is_valid_domain "$PANEL_DOMAIN" || die "domain-acme mode requires a valid --domain (e.g. panel.example.com)"
	if [ -n "$LUCI_DOMAIN" ]; then
		is_valid_domain "$LUCI_DOMAIN" || die "Invalid --luci-domain '${LUCI_DOMAIN}'"
		[ "$LUCI_DOMAIN" != "$PANEL_DOMAIN" ] || die "--luci-domain must differ from --domain"
	fi
else
	PANEL_DOMAIN=""
	WWW_REDIRECT=0
	LUCI_DOMAIN=""
fi

check_resources
install_packages

mkdir -p "${DESTDIR}/etc/routerctl"
chmod 755 "${DESTDIR}/etc/routerctl"

backup_existing_configs
ensure_clash_secret
ensure_auth_json
ensure_luci_htpasswd
# Clear password variable from memory immediately after hashing
PASSWORD=""
ensure_tls_cert
write_config_json
install_default_data_files
install_code_and_web
install_system_scripts
render_nginx_config
configure_nginx_uci
configure_uhttpd
configure_dnsmasq
configure_firewall_wan
install_crontabs
activate_and_verify
print_optional_guidance
print_summary
