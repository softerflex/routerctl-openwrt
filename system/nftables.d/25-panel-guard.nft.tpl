# Hardened WAN Web Panel brute-force & flood protection for TCP port __PANEL_PORT__
# Included inside table inet fw4 by firewall4 (installed ONLY in domain-acme / WAN-exposed mode).
# Note: Linux 6.12 nft_connlimit does not support NFT_SET_TIMEOUT on ct-count dynamic sets;
# panel_conn is bounded to size 4096 and flushed every 6h via /etc/crontabs/root.

set panel_ban {
	type ipv4_addr
	size 16384
	flags dynamic,timeout
	timeout 1h
}

set panel_rate {
	type ipv4_addr
	size 16384
	flags dynamic,timeout
	timeout 2m
}

set panel_conn {
	type ipv4_addr
	size 4096
	flags dynamic
}

chain panel_ban_log_drop {
	limit rate 2/minute burst 4 packets log prefix "PANEL-BAN: " level warn
	counter drop
}

chain panel_guard_input {
	type filter hook input priority filter - 5; policy accept;
	iifname "__WAN_DEV__" tcp dport __PANEL_PORT__ ip saddr @panel_ban counter drop
	iifname "__WAN_DEV__" tcp dport __PANEL_PORT__ ct state new tcp flags & (fin|syn|rst|ack) == syn add @panel_rate { ip saddr limit rate over 20/minute burst 30 packets } add @panel_ban { ip saddr } jump panel_ban_log_drop
	iifname "__WAN_DEV__" tcp dport __PANEL_PORT__ ct state new tcp flags & (fin|syn|rst|ack) == syn add @panel_conn { ip saddr ct count over 12 } counter drop
}
