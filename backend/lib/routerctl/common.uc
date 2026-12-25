// Slim shared constants & core delegates (preserves init.d, hotplug, net/* compatibility)
import * as fs from "fs";
import * as util from "/usr/lib/routerctl/core/util.uc";
import * as lock from "/usr/lib/routerctl/core/lock.uc";
import * as store from "/usr/lib/routerctl/core/store.uc";
import * as instance from "/usr/lib/routerctl/core/instance.uc";
import * as proc from "/usr/lib/routerctl/core/proc.uc";

const MOD_MAP = {
	instance: "/usr/lib/routerctl/core/instance.uc",
	proc:     "/usr/lib/routerctl/core/proc.uc",
	jobs:     "/usr/lib/routerctl/core/jobs.uc",
	config:   "/usr/lib/routerctl/net/config.uc",
	clash:    "/usr/lib/routerctl/net/clash.uc",
	fw:       "/usr/lib/routerctl/net/fw.uc",
	probes:   "/usr/lib/routerctl/net/probes.uc",
	health:   "/usr/lib/routerctl/domains/health.uc",
	watchdog: "/usr/lib/routerctl/domains/watchdog.uc",
	vpn:      "/usr/lib/routerctl/domains/vpn/pool.uc",
	smart:    "/usr/lib/routerctl/domains/vpn/smart.uc",
	subs:     "/usr/lib/routerctl/domains/vpn/subs.uc",
	groups:   "/usr/lib/routerctl/domains/routing/groups.uc",
	inspect:  "/usr/lib/routerctl/domains/routing/inspect.uc",
	zapret:   "/usr/lib/routerctl/domains/zapret/service.uc",
	zlists:   "/usr/lib/routerctl/domains/zapret/lists.uc",
	tgws:     "/usr/lib/routerctl/domains/tgws.uc",
	openflux: "/usr/lib/routerctl/domains/openflux.uc",
	devices:  "/usr/lib/routerctl/domains/devices.uc",
	system:   "/usr/lib/routerctl/domains/system.uc",
	traffic:  "/usr/lib/routerctl/domains/traffic.uc",
	troubleshoot: "/usr/lib/routerctl/domains/troubleshoot.uc",
	backup:   "/usr/lib/routerctl/domains/backup.uc"
};

export function mod(name) {
	let p = MOD_MAP[name];
	if (!p) return null;
	if (!global.__rctl_mods) global.__rctl_mods = {};
	if (!global.__rctl_mods[name]) {
		let fn = loadstring('import * as m from "' + p + '"; return m;');
		global.__rctl_mods[name] = fn();
	}
	return global.__rctl_mods[name];
};

export const CONF_DIR     = "/etc/routerctl";
export const LIST_DIR     = "/etc/routerctl/lists";
export const LOCK_DIR     = lock.LOCK_DIR;
export const RUN_DIR      = lock.RUN_DIR;
export const CONFIG_FILE  = instance.CONFIG_FILE;
export const STATE_FILE   = store.STATE_FILE;
export const SERVERS_FILE = store.SERVERS_FILE;
export const DEVICES_FILE = store.DEVICES_FILE;
export const GROUPS_FILE  = "/etc/routerctl/route-groups.json";
export const SINGBOX_CFG  = "/etc/sing-box/config.json";
export const CLASH_API    = "http://127.0.0.1:9090";
export const HEALTH_FILE  = store.HEALTH_FILE;
export const DEFAULT_STATE = store.DEFAULT_STATE;

export const YT_DOMAINS = [
	"youtube.com", "youtu.be", "yt.be", "googlevideo.com", "ytimg.com", "ggpht.com",
	"youtubei.googleapis.com", "jnn-pa.googleapis.com", "youtube.googleapis.com",
	"youtubeembeddedplayer.googleapis.com", "youtube-nocookie.com", "youtubekids.com",
	"youtubegaming.com", "youtubeeducation.com", "youtubefanfest.com",
	"youtubemobilesupport.com", "withyoutube.com", "yt3.googleusercontent.com",
	"wide-youtube.l.google.com", "youtube-ui.l.google.com", "ytimg.l.google.com",
	"yt-video-upload.l.google.com", "nhacmp3youtube.com", "returnyoutubedislikeapi.com",
	"yting.com", "youtube.ru", "youtube.tv", "youtubego.com"
];

export const DC_DOMAINS = [
	"discord.com", "discord.gg", "discordapp.com", "discordapp.net", "discordcdn.com",
	"discord.media", "discordstatus.com", "discord.app", "discord.co", "discord.design",
	"discord.dev", "discord.gift", "discord.gifts", "discord.new", "discord.store",
	"discord.status", "discord-activities.com", "discordactivities.com", "discordmerch.com",
	"discordpartygames.com", "discordsays.com", "discordsez.com", "dis.gd",
	"discord-attachments-uploads-prd.storage.googleapis.com"
];

export const TG_DOMAINS = [
	"telegram.org", "t.me", "telegram.me", "telegram.dog", "telegram.space",
	"telegra.ph", "telesco.pe", "stel.la", "updates.tdesktop.com",
	"cdn-telegram.org", "telegram-cdn.org", "tdesktop.com"
];

export const TG_WEB_IPS = [
	"149.154.164.13", "149.154.164.24", "149.154.164.25", "149.154.165.133",
	"149.154.165.137", "149.154.166.110", "149.154.167.80", "149.154.167.99",
	"149.154.170.96", "149.154.170.100", "149.154.170.200", "149.154.171.236",
	"149.154.171.237", "149.154.174.100", "149.154.174.200", "149.154.175.204",
	"149.154.175.205", "149.154.175.209"
];

export const TG_CIDRS = [
	"91.108.56.0/22", "91.108.4.0/22", "91.108.8.0/22", "91.108.16.0/22",
	"91.108.12.0/22", "149.154.160.0/20", "91.105.192.0/23", "91.108.20.0/22",
	"185.76.151.0/24", "95.161.76.100/32"
];

export const domain_matches_suffix = util.domain_matches_suffix;
export const shell_quote           = util.shell_quote;
export const is_valid_ipv4         = util.is_valid_ipv4;
export const is_valid_ip_or_cidr   = util.is_valid_ip_or_cidr;
export const urlencode             = util.urlencode;
export const urldecode             = util.urldecode;
export const clean_domain          = util.clean_domain;
export const normalize_items       = util.normalize_items;
export const is_lock_held          = lock.is_held;
export const sh_exec               = proc.sh_exec;
export const find_procs            = proc.find_procs;
export const find_pids             = proc.find_pids;
export const load_json             = store.read_json;
export const get_config            = instance.get_config;
export const load_state            = store.load_state;
export const save_state            = store.save_state;
export const load_servers          = store.load_servers;
export const save_servers          = store.save_servers;
export const load_devices          = store.load_devices;
export const save_devices          = store.save_devices;

export function ensure_private_dir(dir) { return util.ensure_dir(dir, util.MODE_DIR_700) || dir; };
export function with_lock(name, fn, opts) {
	let o = opts;
	if (!o && lock.canonical_name(name) == "state.lock") o = { reentrant: true };
	return lock.with_lock(name, fn, o);
};
export function with_state_lock(fn) { return lock.with_lock("state.lock", fn, { reentrant: true }); };
export function gen_hex(nbytes) {
	let h = util.random_hex(nbytes || 16);
	if (!h) die("Unable to read random bytes from /dev/urandom");
	return h;
};
export function write_json_atomic(path, obj, mode, pretty) {
	return util.atomic_write_json(path, obj, (mode != null) ? mode : util.MODE_FIL_600, pretty);
};
export function save_json(path, obj, pretty, mode) {
	return util.atomic_write_json(path, obj, (mode != null) ? mode : util.MODE_FIL_600, !!pretty);
};

export function has_device_vpn_override(dev_data) {
	let devs = (dev_data || store.load_devices())?.devices || {};
	for (let mac, d in devs) {
		if (!d || !util.is_valid_ipv4(d.ip)) continue;
		if (d.vpn != "off" && (d.vpn_mode in ["all", "blacklist", "whitelist"])) return true;
	}
	return false;
};

export function should_run_vpn(st, srv_data, dev_data) {
	let s = st || store.load_state();
	let sv = srv_data || store.load_servers();
	if (s.vpn_enabled === false) return false;
	if (type(sv?.servers) != "array" || length(sv.servers) == 0) return false;
	if (s.mode != "direct") return true;
	if (s.openflux_enabled === true && (s.openflux_egress || "vpn") == "vpn") return true;
	return has_device_vpn_override(dev_data);
};

export function list_path(kind) {
	if (kind == "p" || kind == "proxy") return LIST_DIR + "/proxy-domains.txt";
	if (kind == "d" || kind == "direct") return LIST_DIR + "/direct-domains.txt";
	if (kind == "i" || kind == "ips") return LIST_DIR + "/direct-ips.txt";
	return null;
};

export function read_list(kind) {
	let p = list_path(kind);
	if (!p) return [];
	let out = [];
	for (let line in split(fs.readfile(p) || "", "\n")) {
		line = trim(replace(replace(line, "\r", ""), /#.*/, ""));
		if (length(line) > 0) push(out, line);
	}
	return out;
};

export function write_list_atomic(path, lines) {
	if (!fs.stat(LIST_DIR)) fs.mkdir(LIST_DIR, 0o755);
	return util.atomic_write_text(path, (length(lines) > 0) ? (join("\n", lines) + "\n") : "", 0o600);
};
