#!/bin/sh
# uacme HTTP-01 challenge hook for routerctl-ssl (isolated 0700 webroot only)
METHOD="$1"
TYPE="$2"
IDENT="$3"
TOKEN="$4"
AUTH="$5"
RUNDIR="/var/run/routerctl-ssl"
WEBROOT="$RUNDIR/webroot/.well-known/acme-challenge"

[ "$TYPE" = "http-01" ] || exit 1
# Strict RFC 8555 base64url token validation: ^[A-Za-z0-9_-]{16,128}$
case "$TOKEN" in
	""|*[!A-Za-z0-9_-]*) exit 1 ;;
esac
_tlen=${#TOKEN}
[ "$_tlen" -ge 16 ] && [ "$_tlen" -le 128 ] || exit 1

case "$METHOD" in
	begin)
		case "$AUTH" in
			""|*[!A-Za-z0-9._-]*) exit 1 ;;
		esac
		[ "${#AUTH}" -le 256 ] || exit 1
		mkdir -p "$RUNDIR" && chmod 700 "$RUNDIR" || exit 1
		mkdir -p "$WEBROOT" || exit 1
		_tmp="$WEBROOT/.${TOKEN}.tmp.$$"
		printf '%s' "$AUTH" > "$_tmp" || { rm -f "$_tmp"; exit 1; }
		chmod 644 "$_tmp" 2>/dev/null
		mv -f "$_tmp" "$WEBROOT/$TOKEN" || { rm -f "$_tmp"; exit 1; }
		exit 0
		;;
	done|failed)
		rm -f "$WEBROOT/$TOKEN"
		exit 0
		;;
	*)
		exit 1
		;;
esac
