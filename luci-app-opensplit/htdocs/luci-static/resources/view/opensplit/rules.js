'use strict';
'require view';
'require form';
'require uci';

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

function makeChip(prefix, values) {
	if (!values) {
		return null;
	}
	var arr = Array.isArray(values) ? values : [values];
	if (arr.length === 0) {
		return null;
	}
	var text = arr.length <= 3
		? arr.join(', ')
		: (arr.slice(0, 3).join(', ') + ' (+' + (arr.length - 3) + ')');
	return E('span', { class: 'os-chip' }, [
		E('span', { class: 'os-chip-key' }, prefix),
		E('span', {}, text)
	]);
}

function validatePortExpr(value) {
	if (!value) {
		return true;
	}
	var parts = value.split(',');
	for (var i = 0; i < parts.length; i++) {
		var p = parts[i].trim();
		if (!p) {
			return _('Invalid empty port entry.');
		}
		if (/^[0-9]+-[0-9]+$/.test(p)) {
			var bounds = p.split('-');
			var start = parseInt(bounds[0], 10);
			var end = parseInt(bounds[1], 10);
			if (start < 1 || end > 65535 || start > end) {
				return _('Port range must be within 1-65535 with start <= end.');
			}
		} else if (/^[0-9]+$/.test(p)) {
			var port = parseInt(p, 10);
			if (port < 1 || port > 65535) {
				return _('Port number must be between 1 and 65535.');
			}
		} else {
			return _('Invalid port expression. Use single ports (443), comma lists (80,443), or ranges (8000-8999).');
		}
	}
	return true;
}

return view.extend({
	load: function() {
		return uci.load('opensplit');
	},

	render: function() {
		ensureStylesheet();
		var gateways = uci.sections('opensplit', 'gateway') || [];
		var gatewayNames = {};
		gateways.forEach(function(gw) {
			gatewayNames[gw['.name']] = gw.name || gw['.name'];
		});
		var defaultPolicy = uci.get('opensplit', 'main', 'default_policy') || 'direct';
		var defaultLabel = defaultPolicy === 'direct'
			? _('Direct WAN')
			: (gatewayNames[defaultPolicy] || defaultPolicy);

		var m = new form.Map('opensplit', _('Split-Routing Rules'));

		var s = m.section(form.GridSection, 'rule', _('Routing Rules'));
		s.anonymous = true;
		s.addremove = true;
		s.sortable = false;
		s.nodescriptions = true;
		s.addbtntitle = _('Add Rule');
		s.modaltitle = function(section_id) {
			var name = uci.get('opensplit', section_id, 'name');
			return name ? _('Edit Rule: %s').format(name) : _('Edit Rule');
		};

		s.tab('general', _('General'));
		s.tab('destination', _('Destination Match'));
		s.tab('source', _('Source Match'));

		var o;

		// --- General Tab ---
		o = s.taboption('general', form.Flag, 'enabled', _('Enabled'));
		o.default = '1';
		o.editable = true;
		o.rmempty = false;

		o = s.taboption('general', form.Value, 'priority', _('Priority'));
		o.datatype = 'uinteger';
		o.default = '100';
		o.rmempty = false;

		o = s.taboption('general', form.Value, 'name', _('Rule Name'));
		o.placeholder = 'China Direct';
		o.rmempty = true;

		o = s.taboption('general', form.ListValue, 'action', _('Action'));
		o.value('direct', _('Direct WAN'));
		o.value('gateway', _('Route via Gateway'));
		o.default = 'gateway';
		o.rmempty = false;
		o.textvalue = function(section_id) {
			var act = uci.get('opensplit', section_id, 'action') || 'gateway';
			if (act === 'direct') {
				return E('span', { class: 'os-pill is-ok' }, [
					E('span', { class: 'os-pill-dot' }),
					_('Direct WAN')
				]);
			}
			var gwId = uci.get('opensplit', section_id, 'gateway') || '';
			if (!gwId) {
				return E('span', { class: 'os-pill is-warn' }, _('Gateway (Unassigned)'));
			}
			return E('span', { class: 'os-pill is-info' }, [
				E('span', { class: 'os-pill-dot' }),
				_('Gateway: %s').format(gatewayNames[gwId] || gwId)
			]);
		};

		o = s.taboption('general', form.ListValue, 'gateway', _('Target Gateway'));
		o.depends('action', 'gateway');
		o.modalonly = true;
		gateways.forEach(function(gw) {
			var gwId = gw['.name'];
			o.value(gwId, '%s (%s)'.format(gw.name || gwId, gwId));
		});
		o.validate = function(section_id, value) {
			var actOpt = this.map.lookupOption('action', section_id);
			var actVal = (actOpt && actOpt[0]) ? actOpt[0].formvalue(section_id) : uci.get('opensplit', section_id, 'action');
			if (actVal === 'gateway' && !(value || '').trim()) {
				return _('Target Gateway is required when Action is "Route via Gateway".');
			}
			return true;
		};

		o = s.taboption('general', form.ListValue, 'proto', _('Protocol'));
		o.value('all', _('All'));
		o.value('tcp', 'TCP');
		o.value('udp', 'UDP');
		o.value('tcpudp', 'TCP + UDP');
		o.value('icmp', 'ICMP');
		o.default = 'all';
		o.rmempty = false;

		// Summary column for Destination (grid display only)
		o = s.option(form.DummyValue, '_dst_summary', _('Destination Summary'));
		o.modalonly = false;
		o.rawhtml = false;
		o.cfgvalue = function(section_id) {
			var chips = [];
			var c;
			if ((c = makeChip('GeoIP', uci.get('opensplit', section_id, 'geoip')))) { chips.push(c); }
			if ((c = makeChip('GeoSite', uci.get('opensplit', section_id, 'geosite')))) { chips.push(c); }
			if ((c = makeChip(_('Domain'), uci.get('opensplit', section_id, 'domain')))) { chips.push(c); }
			if ((c = makeChip('IPv4', uci.get('opensplit', section_id, 'dst_ip')))) { chips.push(c); }
			if ((c = makeChip('IPv6', uci.get('opensplit', section_id, 'dst_ip6')))) { chips.push(c); }
			if ((c = makeChip(_('Port'), uci.get('opensplit', section_id, 'dst_port')))) { chips.push(c); }
			if (chips.length === 0) {
				return E('span', { class: 'os-muted' }, _('Any Destination'));
			}
			return E('div', { class: 'os-chip-list' }, chips);
		};

		// Summary column for Source (grid display only)
		o = s.option(form.DummyValue, '_src_summary', _('Source Summary'));
		o.modalonly = false;
		o.rawhtml = false;
		o.cfgvalue = function(section_id) {
			var chips = [];
			var c;
			if ((c = makeChip('MAC', uci.get('opensplit', section_id, 'src_mac')))) { chips.push(c); }
			if ((c = makeChip('IPv4', uci.get('opensplit', section_id, 'src_ip')))) { chips.push(c); }
			if ((c = makeChip('IPv6', uci.get('opensplit', section_id, 'src_ip6')))) { chips.push(c); }
			if (chips.length === 0) {
				return E('span', { class: 'os-muted' }, _('Any Source'));
			}
			return E('div', { class: 'os-chip-list' }, chips);
		};

		// --- Destination Match Tab ---
		o = s.taboption('destination', form.DynamicList, 'geoip', _('GeoIP Tags / Sources'));
		o.modalonly = true;
		o.optional = true;
		['cn', 'private', 'hk', 'jp', 'sg', 'tw', 'us', 'telegram', 'google', 'cloudflare'].forEach(function(tag) {
			o.value(tag);
		});

		o = s.taboption('destination', form.DynamicList, 'geosite', _('GeoSite Tags / Sources'));
		o.modalonly = true;
		o.optional = true;
		['cn', 'geolocation-!cn', 'google', 'github', 'openai', 'netflix', 'youtube', 'apple', 'microsoft', 'steam', 'telegram'].forEach(function(tag) {
			o.value(tag);
		});

		o = s.taboption('destination', form.DynamicList, 'domain', _('Custom Domains'));
		o.modalonly = true;
		o.optional = true;
		o.placeholder = 'openai.com';

		o = s.taboption('destination', form.DynamicList, 'dst_ip', _('Destination IPv4 / CIDR'));
		o.modalonly = true;
		o.optional = true;
		o.datatype = 'cidr4';
		o.placeholder = '1.1.1.0/24';

		o = s.taboption('destination', form.DynamicList, 'dst_ip6', _('Destination IPv6 / CIDR'));
		o.modalonly = true;
		o.optional = true;
		o.datatype = 'cidr6';
		o.placeholder = '2606:4700::/32';

		o = s.taboption('destination', form.DynamicList, 'dst_port', _('Destination Ports'));
		o.modalonly = true;
		o.optional = true;
		o.placeholder = '443';
		o.validate = function(section_id, value) {
			return validatePortExpr(value);
		};

		// --- Source Match Tab ---
		o = s.taboption('source', form.DynamicList, 'src_mac', _('Source MAC Addresses'));
		o.modalonly = true;
		o.optional = true;
		o.datatype = 'macaddr';
		o.placeholder = 'aa:bb:cc:dd:ee:ff';

		o = s.taboption('source', form.DynamicList, 'src_ip', _('Source IPv4 / CIDR'));
		o.modalonly = true;
		o.optional = true;
		o.datatype = 'cidr4';
		o.placeholder = '192.168.1.0/24';

		o = s.taboption('source', form.DynamicList, 'src_ip6', _('Source IPv6 / CIDR'));
		o.modalonly = true;
		o.optional = true;
		o.datatype = 'cidr6';
		o.placeholder = 'fd00::/64';

		return m.render().then(function(mapNode) {
			return E('div', { class: 'os-page' }, mapNode);
		});
	}
});
