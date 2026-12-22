'use strict';
'require view';
'require form';
'require uci';
'require rpc';

var callNetworkDump = rpc.declare({
	object: 'network.interface',
	method: 'dump',
	expect: { interface: [] }
});

function ensureStylesheet() {
	if (document.getElementById('opensplit-css')) {
		return;
	}
	var link = document.createElement('link');
	link.id = 'opensplit-css';
	link.rel = 'stylesheet';
	link.href = L.resource('opensplit/opensplit.css');
	document.head.appendChild(link);
}

function parseHex32(val) {
	if (!val || !/^0x[0-9a-fA-F]{1,8}$/.test(val)) {
		return null;
	}
	return parseInt(val, 16) >>> 0;
}

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('opensplit'),
			callNetworkDump().catch(function() { return []; })
		]);
	},

	render: function(data) {
		ensureStylesheet();
		var interfaces = Array.isArray(data[1]) ? data[1] : [];
		var gateways = uci.sections('opensplit', 'gateway') || [];

		var lanDevices = { 'br-lan': true };
		var wanIfaces = { 'wan': true };
		var wan6Ifaces = { 'wan6': true };

		interfaces.forEach(function(iface) {
			if (iface.l3_device) {
				lanDevices[iface.l3_device] = true;
			}
			if (iface.device) {
				lanDevices[iface.device] = true;
			}
			if (iface.interface) {
				wanIfaces[iface.interface] = true;
				wan6Ifaces[iface.interface] = true;
			}
		});

		var m = new form.Map('opensplit', _('OpenSplit General Settings'));

		var s = m.section(form.NamedSection, 'main', 'global', _('Global Settings'));
		s.anonymous = false;
		s.addremove = false;

		s.tab('basic', _('Basic'));
		s.tab('geo', _('GeoIP / GeoSite'));
		s.tab('nss', _('NSS & Failover'));
		s.tab('advanced', _('Advanced'));

		var o;

		// --- Basic Tab ---
		o = s.taboption('basic', form.Flag, 'enabled', _('Enable OpenSplit'));
		o.default = '0';
		o.rmempty = false;

		o = s.taboption('basic', form.DynamicList, 'lan_ifaces', _('LAN Ingress Devices'));
		o.default = 'br-lan';
		o.rmempty = false;
		Object.keys(lanDevices).sort().forEach(function(dev) {
			o.value(dev);
		});

		o = s.taboption('basic', form.DynamicList, 'wan_ifaces', _('WAN IPv4 Interfaces'));
		o.default = 'wan';
		Object.keys(wanIfaces).sort().forEach(function(name) {
			o.value(name);
		});

		o = s.taboption('basic', form.DynamicList, 'wan6_ifaces', _('WAN IPv6 Interfaces'));
		o.default = 'wan6';
		Object.keys(wan6Ifaces).sort().forEach(function(name) {
			o.value(name);
		});

		o = s.taboption('basic', form.ListValue, 'default_policy', _('Default Policy'));
		o.value('direct', _('Direct WAN (direct)'));
		gateways.forEach(function(gw) {
			var gwId = gw['.name'];
			var gwName = gw.name || gwId;
			var disabledSuffix = (gw.enabled === '0') ? (' [' + _('Disabled') + ']') : '';
			o.value(gwId, '%s (%s)%s'.format(gwName, gwId, disabledSuffix));
		});
		o.default = 'direct';
		o.rmempty = false;

		// --- GeoIP / GeoSite Tab ---
		o = s.taboption('geo', form.ListValue, 'geo_mirror', _('Geo Feed Mirror'));
		o.value('jsdelivr', _('jsDelivr CDN (Recommended)'));
		o.value('github', _('GitHub Raw'));
		o.value('ghproxy', _('GH-Proxy Mirror'));
		o.value('custom', _('Custom Base URL'));
		o.default = 'jsdelivr';
		o.rmempty = false;

		o = s.taboption('geo', form.Value, 'geo_custom_base_url', _('Custom Geo Base URL'));
		o.depends('geo_mirror', 'custom');
		o.placeholder = 'https://mirror.example.com/meta-rules-dat/meta/geo';
		o.validate = function(section_id, value) {
			if (!value) {
				return _('Custom base URL is required when mirror is set to Custom.');
			}
			if (!/^https?:\/\/[^\s]+$/.test(value)) {
				return _('Must be a valid http:// or https:// URL.');
			}
			return true;
		};

		o = s.taboption('geo', form.Flag, 'auto_update', _('Auto-Update Geo Lists'));
		o.default = '1';
		o.rmempty = false;

		o = s.taboption('geo', form.Value, 'auto_update_cron', _('Auto-Update Cron Schedule'));
		o.depends('auto_update', '1');
		o.default = '30 4 * * 1';
		o.placeholder = '30 4 * * 1';
		o.validate = function(section_id, value) {
			if (!value) {
				return _('Cron schedule cannot be empty.');
			}
			var fields = value.trim().split(/\s+/);
			if (fields.length !== 5) {
				return _('Cron schedule must contain exactly 5 space-separated fields.');
			}
			return true;
		};

		o = s.taboption('geo', form.Value, 'geosite_timeout', _('GeoSite Dynamic Set Timeout'));
		o.default = '6h';
		o.value('30m', '30m');
		o.value('2h', '2h');
		o.value('6h', '6h');
		o.value('12h', '12h');
		o.value('1d', '1d');
		o.validate = function(section_id, value) {
			if (!/^[1-9][0-9]*[smhd]$/.test(value || '')) {
				return _('Must be a positive duration ending with s, m, h, or d (e.g. 6h).');
			}
			return true;
		};

		o = s.taboption('geo', form.Value, 'dnsmasq_conf_dir', _('dnsmasq Config Directory'));
		o.default = 'auto';
		o.placeholder = 'auto';

		// --- NSS & Failover Tab ---
		o = s.taboption('nss', form.ListValue, 'nss_mode', _('Qualcomm Offload Stack Mode'));
		o.value('auto', _('Auto-detect (Recommended)'));
		o.value('ppe-nss', _('PPE + NSS (openwrt-ppe-nss)'));
		o.value('nss-ecm', _('Classic NSS-ECM (qca-nss-ecm)'));
		o.value('generic', _('Generic OpenWrt'));
		o.value('off', _('Disable NSS Checks'));
		o.default = 'auto';
		o.rmempty = false;

		o = s.taboption('nss', form.Flag, 'defunct_on_failover', _('Flush Gateway Flows on Failover'));
		o.default = '1';
		o.rmempty = false;

		o = s.taboption('nss', form.Flag, 'defunct_on_failback', _('Flush Existing Flows on Failback'));
		o.default = '0';
		o.rmempty = false;

		// --- Advanced Tab ---
		o = s.taboption('advanced', form.Value, 'mark_mask', _('fwmark Bitmask'));
		o.default = '0x00ff0000';
		o.placeholder = '0x00ff0000';
		o.validate = function(section_id, value) {
			var parsed = parseHex32(value);
			if (parsed === null || parsed === 0) {
				return _('Must be a non-zero 32-bit hexadecimal mask such as 0x00ff0000.');
			}
			return true;
		};

		o = s.taboption('advanced', form.Value, 'direct_mark', _('Direct WAN Mark'));
		o.default = '0x00fe0000';
		o.placeholder = '0x00fe0000';
		o.validate = function(section_id, value) {
			var dm = parseHex32(value);
			if (dm === null || dm === 0) {
				return _('Must be a non-zero 32-bit hexadecimal value such as 0x00fe0000.');
			}
			var maskEl = this.map.lookupOption('mark_mask', section_id);
			var maskVal = (maskEl && maskEl[0]) ? maskEl[0].formvalue(section_id) : uci.get('opensplit', section_id, 'mark_mask');
			var mm = parseHex32(maskVal || '0x00ff0000');
			if (mm !== null && ((dm & mm) >>> 0) !== dm) {
				return _('Direct mark must fall completely inside mark_mask.');
			}
			return true;
		};

		o = s.taboption('advanced', form.ListValue, 'log_level', _('Log Level'));
		o.value('error', _('Error'));
		o.value('warn', _('Warning'));
		o.value('info', _('Info'));
		o.value('debug', _('Debug'));
		o.default = 'info';
		o.rmempty = false;

		return m.render().then(function(mapNode) {
			return E('div', { class: 'os-page' }, mapNode);
		});
	}
});
