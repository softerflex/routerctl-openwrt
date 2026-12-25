# RouterCtl Domain + ACME HTTPS nginx configuration (rendered from nginx-domain.conf.tpl)
# Keeps WAN:80 completely free for Let's Encrypt HTTP-01 validation; rejects raw-IP / unknown-SNI TLS.

user nobody nogroup;
worker_processes 1;
pid /var/run/nginx.pid;
error_log stderr warn;

events {
	worker_connections 256;
}

http {
	include /etc/nginx/mime.types;
	default_type application/octet-stream;

	server_tokens off;
	server_names_hash_bucket_size 64;
	sendfile on;
	tcp_nopush on;
	keepalive_timeout 30;
	access_log off;

	log_format auth_min '$remote_addr - $remote_user [$time_local] "$request_method $uri $server_protocol" $status $body_bytes_sent "$http_user_agent"';

	gzip on;
	gzip_comp_level 5;
	gzip_min_length 256;
	gzip_proxied any;
	gzip_vary on;
	gzip_types text/plain text/css application/json application/javascript text/javascript text/xml image/svg+xml;

	ssl_protocols TLSv1.2 TLSv1.3;
	ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;
	ssl_prefer_server_ciphers off;
	ssl_session_cache shared:SSL:512k;
	ssl_session_timeout 30m;
	ssl_session_tickets off;

	geo $is_lan {
		default 0;
		127.0.0.1 1;
		__LAN_CIDR__ 1;
	}

	map $is_lan $wan_ip {
		1 "";
		default $binary_remote_addr;
	}

	map $status $log_fail {
		"~^(401|403|429)$" 1;
		default 0;
	}

	map $http_x_requested_with $xrw_flag {
		"routerctl" "routerctl";
		default "";
	}

	map $http_sec_fetch_site $sfs_flag {
		"same-origin" "same-origin";
		"none" "none";
		"" "";
		default "cross";
	}

	map $http_x_api_version $apiv_flag {
		"2" "2";
		default "";
	}

	map "$request_method:$http_cookie" $unauth_post {
		"~^POST:(?:.*;\s*)?(?:__Host-)?rctl_sid=[0-9a-f]{64}(?:;|$)" 0;
		"~^POST:" 1;
		default 0;
	}

	map "$request_method:$arg_a:$unauth_post" $panel_login_key {
		"~^POST:.*:1$" $binary_remote_addr;
		"~^POST:(?:login|auth\.login):" $binary_remote_addr;
		default "";
	}

	limit_conn_zone $binary_remote_addr zone=per_ip:256k;
	limit_req_zone $panel_login_key zone=panel_login:256k rate=5r/m;
	limit_req_zone $wan_ip zone=panel_api:256k rate=30r/m;
	limit_req_zone $wan_ip zone=luci_req:256k rate=15r/m;
	limit_req_zone $wan_ip zone=luci_ubus:256k rate=20r/m;
	limit_req_status 429;
	limit_conn_status 429;

	# --- LAN HTTP (__LAN_IP__:80 ONLY — keeps WAN:80 free for Let's Encrypt HTTP-01) ---
__LAN_HTTP_REDIRECT_BLOCKS__
	server {
		listen __LAN_IP__:80 default_server;
		server_name __LAN_IP__ _;
		client_max_body_size 64m;
		client_body_buffer_size 64k;

		add_header X-Frame-Options "SAMEORIGIN" always;
		add_header X-Content-Type-Options "nosniff" always;

		location / {
			add_header X-Frame-Options "SAMEORIGIN" always;
			add_header X-Content-Type-Options "nosniff" always;
			proxy_hide_header X-Frame-Options;
			proxy_hide_header X-Content-Type-Options;
			proxy_pass http://127.0.0.1:8081;
			proxy_http_version 1.1;
			proxy_set_header Host $http_host;
			proxy_set_header X-Real-IP $remote_addr;
			proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
			proxy_redirect http://127.0.0.1:8081/ /;
			proxy_read_timeout 90s;
			proxy_connect_timeout 5s;
			proxy_buffering off;
		}
	}

	# --- Reject raw-IP / unknown-SNI TLS connections ---
	server {
		listen 0.0.0.0:__PANEL_PORT__ ssl default_server;
		ssl_reject_handshake on;
	}
__WWW_BLOCK__
	# --- Panel HTTPS (__PANEL_DOMAIN__) ---
	server {
		listen 0.0.0.0:__PANEL_PORT__ ssl;
		http2 on;
		server_name __PANEL_DOMAIN__;

		ssl_certificate /etc/routerctl/cert.pem;
		ssl_certificate_key /etc/routerctl/key.pem;

		access_log syslog:server=unix:/dev/log,facility=daemon,tag=nginx_auth,severity=notice,nohostname auth_min if=$log_fail;

		client_max_body_size 1m;
		limit_conn per_ip 20;

		root /www-panel;
		index index.html;

		include /etc/nginx/conf.d/sec-panel.inc;

		location ~ /\. {
			deny all;
		}

		location @method_405 {
			include /etc/nginx/conf.d/sec-panel.inc;
			add_header Allow "GET, POST" always;
			add_header Cache-Control "no-store" always;
			default_type application/json;
			return 405 '{"ok":false,"error":"Method not allowed"}';
		}

		location = /cgi-bin/api {
			include /etc/nginx/conf.d/sec-panel.inc;
			error_page 405 = @method_405;
			if ($request_method !~ ^(GET|POST)$) {
				return 405;
			}
			limit_req zone=panel_api burst=15 nodelay;
			limit_req zone=panel_login burst=5 nodelay;
			proxy_hide_header X-Content-Type-Options;
			proxy_hide_header X-Frame-Options;
			proxy_hide_header Referrer-Policy;
			proxy_pass http://127.0.0.1:8082;
			proxy_http_version 1.1;
			proxy_set_header Host $http_host;
			proxy_set_header X-Real-IP $remote_addr;
			proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
			proxy_set_header X-Forwarded-Proto https;
			proxy_set_header X-HTTP-Method-Override "ip=$remote_addr;xrw=$xrw_flag;proto=https;sfs=$sfs_flag;apiv=$apiv_flag";
			proxy_read_timeout 65s;
			proxy_connect_timeout 5s;
			proxy_buffering off;
		}

		location ^~ /cgi-bin/ {
			return 404;
		}

		location = / {
			include /etc/nginx/conf.d/sec-panel.inc;
			add_header Cache-Control "no-cache" always;
			try_files /index.html =404;
		}

		location = /index.html {
			include /etc/nginx/conf.d/sec-panel.inc;
			add_header Cache-Control "no-cache" always;
		}

		location ~* \.(css|js|svg|ico|woff2|json)$ {
			include /etc/nginx/conf.d/sec-panel.inc;
			add_header Cache-Control "public, max-age=31536000, immutable" always;
			try_files $uri =404;
		}

		location / {
			try_files $uri =404;
		}
	}
__LUCI_BLOCK__
}
