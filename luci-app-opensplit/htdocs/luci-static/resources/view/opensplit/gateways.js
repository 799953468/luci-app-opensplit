'use strict';
'require view';
'require form';
'require uci';
'require rpc';
'require ui';

var callNetworkDump = rpc.declare({
	object: 'network.interface',
	method: 'dump',
	expect: { interface: [] }
});

var callListNeighbors = rpc.declare({
	object: 'opensplit',
	method: 'list_neighbors',
	expect: { devices: [] }
});

var callResolveGatewayV6 = rpc.declare({
	object: 'opensplit',
	method: 'resolve_gateway_v6',
	params: ['ipv4', 'iface', 'mac'],
	expect: {}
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

function isLinkLocalV6(addr) {
	return /^fe[89ab][0-9a-f]:/i.test((addr || '').trim());
}

function isValidIpv4(addr) {
	var s = (addr || '').trim();
	if (!/^[0-9]+(\.[0-9]+){3}$/.test(s)) {
		return false;
	}
	var parts = s.split('.');
	for (var i = 0; i < 4; i++) {
		if (parts[i].length > 1 && parts[i].charAt(0) === '0') {
			return false;
		}
		var n = parseInt(parts[i], 10);
		if (isNaN(n) || n < 0 || n > 255) {
			return false;
		}
	}
	return true;
}

function isValidIpv6(addr) {
	var s = (addr || '').trim();
	if (!s || /[^0-9a-fA-F:]/.test(s) || /:::/.test(s)) {
		return false;
	}
	var dcMatches = s.match(/::/g);
	if (dcMatches && dcMatches.length > 1) {
		return false;
	}
	if (!dcMatches) {
		var groups = s.split(':');
		if (groups.length !== 8) {
			return false;
		}
		for (var i = 0; i < groups.length; i++) {
			if (!/^[0-9a-fA-F]{1,4}$/.test(groups[i])) {
				return false;
			}
		}
		return true;
	}
	var idx = s.indexOf('::');
	var left = s.slice(0, idx);
	var right = s.slice(idx + 2);
	var gl = left ? left.split(':') : [];
	var gr = right ? right.split(':') : [];
	if (gl.length + gr.length >= 8) {
		return false;
	}
	for (var j = 0; j < gl.length; j++) {
		if (!/^[0-9a-fA-F]{1,4}$/.test(gl[j])) {
			return false;
		}
	}
	for (var k = 0; k < gr.length; k++) {
		if (!/^[0-9a-fA-F]{1,4}$/.test(gr[k])) {
			return false;
		}
	}
	return true;
}

function getOptionFormValue(map, optName, section_id) {
	var opt = map.lookupOption(optName, section_id);
	if (opt && opt[0]) {
		var v = opt[0].formvalue(section_id);
		if (v !== undefined && v !== null) {
			return String(v).trim();
		}
	}
	return String(uci.get('opensplit', section_id, optName) || '').trim();
}

function setOptionUIValue(map, optName, section_id, value) {
	var opt = map.lookupOption(optName, section_id);
	if (!opt || !opt[0]) {
		return false;
	}
	var uiEl = opt[0].getUIElement(section_id);
	if (uiEl && typeof uiEl.setValue === 'function') {
		uiEl.setValue(value);
		if (typeof uiEl.triggerValidation === 'function') {
			uiEl.triggerValidation();
		}
		return true;
	}
	return false;
}

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('opensplit'),
			callNetworkDump().catch(function() { return []; }),
			callListNeighbors().catch(function() { return []; })
		]);
	},

	render: function(data) {
		ensureStylesheet();
		var interfaces = Array.isArray(data[1]) ? data[1] : [];
		var neighbors = Array.isArray(data[2]) ? data[2] : [];
		var gateways = uci.sections('opensplit', 'gateway') || [];

		var devices = { 'br-lan': true, 'lan4': true };
		interfaces.forEach(function(iface) {
			if (iface.l3_device) {
				devices[iface.l3_device] = true;
			}
			if (iface.device) {
				devices[iface.device] = true;
			}
		});

		var markMaskHex = uci.get('opensplit', 'main', 'mark_mask') || '0x00ff0000';
		var directMarkHex = uci.get('opensplit', 'main', 'direct_mark') || '0x00fe0000';
		var markMask = parseHex32(markMaskHex) || 0x00ff0000;
		var directMark = parseHex32(directMarkHex) || 0x00fe0000;

		var m = new form.Map('opensplit', _('Bypass Gateways'));

		var s = m.section(form.GridSection, 'gateway', _('Configured Gateways'));
		s.anonymous = false;
		s.addremove = true;
		s.sortable = false;
		s.nodescriptions = true;
		s.addbtntitle = _('Add Gateway');
		s.sectiontitle = function(section_id) {
			return uci.get('opensplit', section_id, 'name') || section_id;
		};
		s.validateAdd = function(section_id) {
			if (!/^[a-z][a-z0-9_]{0,23}$/.test(section_id || '')) {
				return _('Gateway ID must start with a lowercase letter and contain 1-24 lowercase letters, digits, or underscores (e.g. gw_main).');
			}
			if (section_id === 'direct' || section_id === 'main') {
				return _('Gateway ID cannot be reserved name "direct" or "main".');
			}
			return true;
		};

		s.tab('network', _('Network & Topology'));
		s.tab('routing', _('Routing & Failover'));
		s.tab('health', _('Health Probe'));

		var o;

		// --- Network & Topology Tab ---
		o = s.taboption('network', form.Flag, 'enabled', _('Enabled'));
		o.default = '1';
		o.editable = true;
		o.rmempty = false;

		o = s.taboption('network', form.Value, 'name', _('Display Name'));
		o.placeholder = 'Main Bypass Gateway';
		o.rmempty = true;

		o = s.taboption('network', form.Value, 'ipv4', _('IPv4 Next-Hop'));
		o.datatype = 'ip4addr';
		o.optional = true;
		o.placeholder = '10.10.10.2';
		neighbors.forEach(function(dev) {
			if (Array.isArray(dev.ipv4)) {
				dev.ipv4.forEach(function(ip4) {
					var extra = [];
					if (dev.hostname) { extra.push(dev.hostname); }
					if (dev.iface) { extra.push(dev.iface); }
					o.value(ip4, extra.length > 0 ? ('%s (%s)'.format(ip4, extra.join(' - '))) : ip4);
				});
			}
		});

		o = s.taboption('network', form.Value, 'ipv6', _('IPv6 Next-Hop'));
		o.optional = true;
		o.placeholder = 'auto';
		o.value('auto', _('Auto-discover from IPv4 (auto)'));
		neighbors.forEach(function(dev) {
			if (Array.isArray(dev.ipv6)) {
				dev.ipv6.forEach(function(ip6) {
					var extra = [];
					if (dev.hostname) { extra.push(dev.hostname); }
					if (Array.isArray(dev.ipv4) && dev.ipv4.length > 0) { extra.push(dev.ipv4[0]); }
					if (dev.iface) { extra.push(dev.iface); }
					o.value(ip6, extra.length > 0 ? ('%s (%s)'.format(ip6, extra.join(' - '))) : ip6);
				});
			}
		});
		o.textvalue = function(section_id) {
			var v = (uci.get('opensplit', section_id, 'ipv6') || '').trim();
			if (v.toLowerCase() === 'auto') {
				return E('span', { class: 'os-pill is-info' }, _('Auto (from IPv4)'));
			}
			return v ? E('code', { class: 'os-code' }, v) : E('span', { class: 'os-muted' }, '-');
		};
		o.validate = function(section_id, value) {
			var trimmed = (value || '').trim();
			if (!trimmed) {
				return true;
			}
			if (trimmed.toLowerCase() === 'auto') {
				var v4Val = getOptionFormValue(this.map, 'ipv4', section_id);
				var macVal = getOptionFormValue(this.map, 'mac', section_id);
				if (!v4Val && !macVal) {
					return _('IPv4 Next-Hop or Gateway MAC Address is required when IPv6 Next-Hop is set to "auto".');
				}
				return true;
			}
			if (!isValidIpv6(trimmed)) {
				return _('Must be a valid IPv6 address, "auto", or empty to disable IPv6.');
			}
			return true;
		};
		o.write = function(section_id, formvalue) {
			var trimmed = (formvalue || '').trim();
			if (trimmed.toLowerCase() === 'auto') {
				trimmed = 'auto';
			}
			return form.Value.prototype.write.apply(this, [section_id, trimmed]);
		};

		o = s.taboption('network', form.Button, '_lookup_v6', _('Auto-Lookup IPv6'));
		o.modalonly = true;
		o.inputstyle = 'action';
		o.inputtitle = _('Lookup IPv6 from IPv4');
		o.onclick = function(ev, section_id) {
			var v4Val = getOptionFormValue(m, 'ipv4', section_id);
			var ifaceVal = getOptionFormValue(m, 'iface', section_id);
			var macVal = getOptionFormValue(m, 'mac', section_id);

			if (!v4Val || !isValidIpv4(v4Val)) {
				ui.addNotification(null, E('p', {}, _('Please enter a valid IPv4 Next-Hop address first.')), 'warning');
				return Promise.resolve();
			}

			return callResolveGatewayV6(v4Val, ifaceVal, macVal).then(function(res) {
				if (res && res.ok && res.ipv6) {
					setOptionUIValue(m, 'ipv6', section_id, res.ipv6);
					if (!ifaceVal && res.iface) {
						setOptionUIValue(m, 'iface', section_id, res.iface);
					}
					if (!macVal && res.mac) {
						setOptionUIValue(m, 'mac', section_id, res.mac);
					}
					var msgParts = [_('Resolved IPv6 %s (%s) from %s.').format(res.ipv6, res.scope || 'unknown', v4Val)];
					if (Array.isArray(res.candidates) && res.candidates.length > 1) {
						var others = res.candidates.filter(function(c) { return c !== res.ipv6; });
						if (others.length > 0) {
							msgParts.push(_('Other candidates: %s').format(others.join(', ')));
						}
					}
					ui.addNotification(null, E('p', {}, msgParts.join(' ')), 'info');
				} else {
					var errMsg = (res && res.error)
						? res.error
						: _('Could not find an IPv6 neighbor for %s. Ensure the gateway is reachable and has IPv6 enabled, or set IPv6 Next-Hop to "auto" to retry automatically.').format(v4Val);
					ui.addNotification(null, E('p', {}, errMsg), 'warning');
				}
			}).catch(function(err) {
				ui.addNotification(null, E('p', {}, _('IPv6 lookup failed: %s').format(err.message || err)), 'error');
			});
		};

		o = s.taboption('network', form.Value, 'iface', _('Egress Interface'));
		o.optional = true;
		o.placeholder = 'lan4';
		Object.keys(devices).sort().forEach(function(dev) {
			o.value(dev);
		});
		o.validate = function(section_id, value) {
			var v6Opt = this.map.lookupOption('ipv6', section_id);
			var v6Val = (v6Opt && v6Opt[0]) ? v6Opt[0].formvalue(section_id) : uci.get('opensplit', section_id, 'ipv6');
			if (isLinkLocalV6(v6Val) && !(value || '').trim()) {
				return _('Egress Interface is mandatory when IPv6 Next-Hop is a link-local (fe80::) address.');
			}
			return true;
		};

		o = s.taboption('network', form.Value, 'mac', _('Gateway MAC Address'));
		o.datatype = 'macaddr';
		o.optional = true;
		o.modalonly = true;
		o.placeholder = '00:e0:4c:68:12:34';

		o = s.taboption('network', form.ListValue, 'topology', _('Topology Mode'));
		o.value('auto', _('Auto-detect'));
		o.value('dedicated', _('Dedicated Port / VLAN (Recommended)'));
		o.value('single-arm', _('Single-Arm on LAN (Requires Gateway SNAT)'));
		o.default = 'auto';
		o.rmempty = false;

		// --- Routing & Failover Tab ---
		o = s.taboption('routing', form.Value, 'priority', _('Priority'));
		o.datatype = 'uinteger';
		o.default = '100';
		o.modalonly = true;
		o.rmempty = false;

		o = s.taboption('routing', form.Value, 'rt_table', _('Routing Table ID'));
		o.optional = true;
		o.modalonly = true;
		o.placeholder = _('Auto (201..250)');
		o.validate = function(section_id, value) {
			if (!value) {
				return true;
			}
			if (!/^[0-9]+$/.test(value)) {
				return _('Routing Table ID must be a positive integer.');
			}
			var n = parseInt(value, 10);
			if (n === 0 || n === 253 || n === 254 || n === 255) {
				return _('Linux reserved tables (0, 253, 254, 255) are forbidden.');
			}
			if (!((n >= 200 && n <= 250) || (n >= 300 && n <= 999))) {
				return _('Routing Table ID must be within 200..250 or 300..999.');
			}
			return true;
		};

		o = s.taboption('routing', form.Value, 'fwmark', _('fwmark'));
		o.optional = true;
		o.modalonly = true;
		o.placeholder = _('Auto (0x00010000..)');
		o.validate = function(section_id, value) {
			if (!value) {
				return true;
			}
			var parsed = parseHex32(value);
			if (parsed === null || parsed === 0) {
				return _('fwmark must be a non-zero 32-bit hex value (e.g. 0x00010000).');
			}
			if (((parsed & markMask) >>> 0) !== parsed) {
				return _('fwmark must fall inside configured mark_mask (%s).').format(markMaskHex);
			}
			if (parsed === directMark) {
				return _('fwmark cannot equal direct_mark (%s).').format(directMarkHex);
			}
			return true;
		};

		o = s.taboption('routing', form.ListValue, 'fallback_gateway', _('Fallback on Failover'));
		o.default = 'direct';
		o.rmempty = false;
		o.load = function(section_id) {
			this.keylist = [];
			this.vallist = [];
			this.value('direct', _('Direct WAN (direct)'));
			var currentGateways = uci.sections('opensplit', 'gateway') || [];
			currentGateways.forEach(function(gw) {
				var gwId = gw['.name'];
				if (gwId !== section_id) {
					this.value(gwId, '%s (%s)'.format(gw.name || gwId, gwId));
				}
			}, this);
			return form.ListValue.prototype.load.apply(this, [section_id]);
		};
		// Populate base choices for grid display rendering
		o.value('direct', _('Direct WAN (direct)'));
		gateways.forEach(function(gw) {
			var gwId = gw['.name'];
			o.value(gwId, '%s (%s)'.format(gw.name || gwId, gwId));
		});

		o = s.taboption('routing', form.Flag, 'ipv6_failover_independent', _('Independent IPv4 / IPv6 Failover'));
		o.default = '1';
		o.modalonly = true;
		o.rmempty = false;

		// --- Health Probe Tab ---
		o = s.taboption('health', form.ListValue, 'check_type', _('Probe Method'));
		o.value('tcp', _('TCP Connect'));
		o.value('icmp', _('ICMP Ping'));
		o.value('dns', _('DNS Query'));
		o.value('http', _('HTTP 204 Check'));
		o.value('none', _('Disabled (Always UP)'));
		o.default = 'tcp';
		o.modalonly = true;
		o.rmempty = false;

		o = s.taboption('health', form.Value, 'check_target_v4', _('IPv4 Probe Target'));
		o.optional = true;
		o.modalonly = true;
		o.placeholder = '10.10.10.2:7890';

		o = s.taboption('health', form.Value, 'check_target_v6', _('IPv6 Probe Target'));
		o.optional = true;
		o.modalonly = true;
		o.placeholder = '[fd00:10:10::2]:7890';

		o = s.taboption('health', form.Value, 'check_interval', _('Probe Interval (s)'));
		o.datatype = 'min(2)';
		o.default = '10';
		o.modalonly = true;
		o.rmempty = false;

		o = s.taboption('health', form.Value, 'check_timeout', _('Probe Timeout (s)'));
		o.datatype = 'range(1,60)';
		o.default = '3';
		o.modalonly = true;
		o.rmempty = false;
		o.validate = function(section_id, value) {
			var timeoutVal = parseInt(value, 10);
			if (isNaN(timeoutVal) || timeoutVal < 1) {
				return _('Timeout must be at least 1 second.');
			}
			var ivOpt = this.map.lookupOption('check_interval', section_id);
			var ivVal = parseInt((ivOpt && ivOpt[0]) ? ivOpt[0].formvalue(section_id) : uci.get('opensplit', section_id, 'check_interval'), 10);
			if (!isNaN(ivVal) && timeoutVal > ivVal) {
				return _('Probe Timeout cannot be greater than Probe Interval.');
			}
			return true;
		};

		o = s.taboption('health', form.Value, 'fail_threshold', _('Failure Threshold'));
		o.datatype = 'min(1)';
		o.default = '3';
		o.modalonly = true;
		o.rmempty = false;

		o = s.taboption('health', form.Value, 'recover_threshold', _('Recovery Threshold'));
		o.datatype = 'min(1)';
		o.default = '2';
		o.modalonly = true;
		o.rmempty = false;

		return m.render().then(function(mapNode) {
			return E('div', { class: 'os-page' }, mapNode);
		});
	}
});
