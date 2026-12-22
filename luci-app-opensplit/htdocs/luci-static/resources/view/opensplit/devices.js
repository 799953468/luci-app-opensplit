'use strict';
'require view';
'require form';
'require uci';
'require rpc';
'require ui';
'require dom';

var callListNeighbors = rpc.declare({
	object: 'opensplit',
	method: 'list_neighbors',
	expect: { devices: [] }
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

function validateIpv6Suffix(value) {
	if (!value) {
		return true;
	}
	var trimmed = value.trim();
	if (!/^::[0-9a-fA-F:]{1,19}$/.test(trimmed)) {
		return _('IPv6 suffix must start with "::" followed by 1 to 4 hexadecimal groups (e.g. ::1234:5678:9abc:def0 or ::100).');
	}
	if (/:::/.test(trimmed) || /:$/.test(trimmed)) {
		return _('Invalid IPv6 suffix syntax.');
	}
	var groups = trimmed.slice(2).split(':');
	if (groups.length < 1 || groups.length > 4) {
		return _('IPv6 Interface-ID suffix must have between 1 and 4 16-bit hex groups (lower 64 bits).');
	}
	for (var i = 0; i < groups.length; i++) {
		if (!/^[0-9a-fA-F]{1,4}$/.test(groups[i])) {
			return _('Each group in IPv6 suffix must be 1 to 4 hex digits.');
		}
	}
	return true;
}

function makeStateBadge(state) {
	var st = (state || 'UNKNOWN').toUpperCase();
	var level = 'muted';
	var dot = false;
	if (st === 'REACHABLE' || st === 'PERMANENT') {
		level = 'ok';
		dot = true;
	} else if (st === 'DELAY' || st === 'PROBE' || st === 'DHCP') {
		level = 'info';
	} else if (st === 'STALE') {
		level = 'warn';
	}
	var children = [];
	if (dot) {
		children.push(E('span', { class: 'os-pill-dot' }));
	}
	children.push(st);
	return E('span', { class: 'os-pill is-' + level }, children);
}

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('opensplit'),
			callListNeighbors().catch(function() { return []; })
		]);
	},

	getConfiguredMacSet: function() {
		var set = {};
		var sections = uci.sections('opensplit', 'bypass_device') || [];
		sections.forEach(function(sec) {
			if (sec.mac) {
				set[sec.mac.toLowerCase()] = true;
			}
		});
		return set;
	},

	renderNeighborsTable: function(neighbors, mapInstance, neighborsContainer, filterQuery) {
		var self = this;
		var configuredMacs = this.getConfiguredMacSet();
		var query = (filterQuery || '').trim().toLowerCase();

		var list = Array.isArray(neighbors) ? neighbors : [];
		if (query) {
			list = list.filter(function(dev) {
				var hay = [
					dev.hostname || '',
					dev.mac || '',
					dev.iface || '',
					Array.isArray(dev.ipv4) ? dev.ipv4.join(' ') : '',
					Array.isArray(dev.ipv6) ? dev.ipv6.join(' ') : ''
				].join(' ').toLowerCase();
				return hay.indexOf(query) !== -1;
			});
		}

		if (list.length === 0) {
			return E('div', { class: 'os-empty' },
				query
					? _('No discovered devices match "%s".').format(filterQuery.trim())
					: _('No active LAN neighbors discovered from neighbor table or DHCP leases.'));
		}

		var bodyRows = list.map(function(dev) {
			var mac = (dev.mac || '').toLowerCase();
			var hostname = dev.hostname || '';
			var v4List = Array.isArray(dev.ipv4) ? dev.ipv4 : [];
			var v6List = Array.isArray(dev.ipv6) ? dev.ipv6 : [];
			var sufList = Array.isArray(dev.ipv6_suffixes) ? dev.ipv6_suffixes : [];
			var alreadyAdded = !!configuredMacs[mac];

			var actionNode;
			if (alreadyAdded) {
				actionNode = E('span', { class: 'os-pill is-ok' }, [
					E('span', { class: 'os-pill-dot' }),
					_('Already Added')
				]);
			} else {
				actionNode = E('button', {
					class: 'btn cbi-button cbi-button-add',
					click: ui.createHandlerFn(self, function() {
						var sid = uci.add('opensplit', 'bypass_device');
						uci.set('opensplit', sid, 'enabled', '1');
						uci.set('opensplit', sid, 'name', hostname || mac);
						uci.set('opensplit', sid, 'mac', mac);
						if (v4List.length > 0) {
							uci.set('opensplit', sid, 'ipv4', v4List[0]);
						}
						uci.set('opensplit', sid, 'comment', _('Added via LAN Neighbor Quick-Add'));

						return uci.save().then(function() {
							ui.changes.init();
							ui.addNotification(null,
								E('p', {}, _('Added %s (%s) as a direct-bypass device. Click "Save & Apply" to activate.').format(hostname || mac, mac)),
								'info');
							dom.content(neighborsContainer, self.renderNeighborsTable(neighbors, mapInstance, neighborsContainer, filterQuery));
							return mapInstance.save().catch(function() {}).then(function() {
								var mapRoot = document.getElementById('opensplit-devices-map');
								if (mapRoot) {
									return mapInstance.render().then(function(newNode) {
										dom.content(mapRoot, newNode);
									});
								}
							});
						});
					})
				}, _('Add Direct Bypass'));
			}

			var v6Nodes = [];
			if (v6List.length === 0) {
				v6Nodes.push(E('span', { class: 'os-muted' }, '-'));
			} else {
				v6List.forEach(function(ip6) {
					v6Nodes.push(E('div', { style: 'margin-bottom:2px;' }, E('code', { class: 'os-code' }, ip6)));
				});
			}

			return E('tr', {}, [
				E('td', {}, hostname ? E('strong', {}, hostname) : E('span', { class: 'os-muted' }, _('Unnamed'))),
				E('td', {}, E('code', { class: 'os-code' }, mac)),
				E('td', {}, v4List.length > 0
					? v4List.map(function(ip4) { return E('div', { style: 'margin-bottom:2px;' }, E('code', { class: 'os-code' }, ip4)); })
					: E('span', { class: 'os-muted' }, '-')),
				E('td', {}, v6Nodes),
				E('td', {}, E('code', { class: 'os-code' }, dev.iface || '-')),
				E('td', {}, makeStateBadge(dev.state)),
				E('td', { class: 'is-right' }, actionNode)
			]);
		});

		return E('div', { class: 'os-table-wrap' }, [
			E('table', { class: 'os-table' }, [
				E('thead', {}, E('tr', {}, [
					E('th', {}, _('Hostname')),
					E('th', {}, _('MAC Address')),
					E('th', {}, _('IPv4 Addresses')),
					E('th', {}, _('IPv6 Addresses')),
					E('th', {}, _('Interface')),
					E('th', {}, _('State')),
					E('th', { class: 'is-right' }, _('Quick Action'))
				])),
				E('tbody', {}, bodyRows)
			])
		]);
	},

	render: function(data) {
		ensureStylesheet();
		var self = this;
		var neighbors = Array.isArray(data[1]) ? data[1] : [];

		var m = new form.Map('opensplit', _('Direct Bypass Devices'));

		var s = m.section(form.GridSection, 'bypass_device', _('Configured Direct-Bypass Devices'));
		s.anonymous = true;
		s.addremove = true;
		s.sortable = false;
		s.nodescriptions = true;
		s.addbtntitle = _('Add Device');
		s.modaltitle = function(section_id) {
			var name = uci.get('opensplit', section_id, 'name');
			return name ? _('Edit Direct Device: %s').format(name) : _('Edit Direct Device');
		};

		var o;

		o = s.option(form.Flag, 'enabled', _('Enabled'));
		o.default = '1';
		o.editable = true;
		o.rmempty = false;

		o = s.option(form.Value, 'name', _('Device Name'));
		o.placeholder = 'Home NAS';
		o.rmempty = true;

		o = s.option(form.Value, 'mac', _('MAC Address (Recommended)'));
		o.datatype = 'macaddr';
		o.optional = true;
		o.placeholder = 'aa:bb:cc:dd:ee:01';
		neighbors.forEach(function(dev) {
			if (dev.mac) {
				var label = dev.mac.toLowerCase();
				var extra = [];
				if (dev.hostname) { extra.push(dev.hostname); }
				if (Array.isArray(dev.ipv4) && dev.ipv4.length > 0) { extra.push(dev.ipv4[0]); }
				if (extra.length > 0) {
					label += ' (' + extra.join(' - ') + ')';
				}
				o.value(dev.mac.toLowerCase(), label);
			}
		});
		o.validate = function(section_id, value) {
			var macVal = (value || '').trim();
			var v4Opt = this.map.lookupOption('ipv4', section_id);
			var v6Opt = this.map.lookupOption('ipv6', section_id);
			var sufOpt = this.map.lookupOption('ipv6_suffix', section_id);
			var v4Val = ((v4Opt && v4Opt[0]) ? v4Opt[0].formvalue(section_id) : uci.get('opensplit', section_id, 'ipv4')) || '';
			var v6Val = ((v6Opt && v6Opt[0]) ? v6Opt[0].formvalue(section_id) : uci.get('opensplit', section_id, 'ipv6')) || '';
			var sufVal = ((sufOpt && sufOpt[0]) ? sufOpt[0].formvalue(section_id) : uci.get('opensplit', section_id, 'ipv6_suffix')) || '';
			if (!macVal && !v4Val.trim() && !v6Val.trim() && !sufVal.trim()) {
				return _('Specify at least one identifier: MAC Address, IPv4, IPv6, or IPv6 Suffix.');
			}
			return true;
		};

		o = s.option(form.Value, 'ipv4', _('Static IPv4 / CIDR'));
		o.datatype = 'cidr4';
		o.optional = true;
		o.placeholder = '192.168.1.100';
		neighbors.forEach(function(dev) {
			if (Array.isArray(dev.ipv4)) {
				dev.ipv4.forEach(function(ip4) {
					o.value(ip4, dev.hostname ? ('%s (%s)'.format(ip4, dev.hostname)) : ip4);
				});
			}
		});

		o = s.option(form.Value, 'ipv6', _('Static IPv6 / CIDR'));
		o.datatype = 'cidr6';
		o.optional = true;
		o.modalonly = true;
		o.placeholder = 'fd00::100';
		neighbors.forEach(function(dev) {
			if (Array.isArray(dev.ipv6)) {
				dev.ipv6.forEach(function(ip6) {
					o.value(ip6, dev.hostname ? ('%s (%s)'.format(ip6, dev.hostname)) : ip6);
				});
			}
		});

		o = s.option(form.Value, 'ipv6_suffix', _('IPv6 Interface-ID Suffix'));
		o.optional = true;
		o.placeholder = '::1234:5678:9abc:def0';
		neighbors.forEach(function(dev) {
			if (Array.isArray(dev.ipv6_suffixes)) {
				dev.ipv6_suffixes.forEach(function(suf) {
					o.value(suf, dev.hostname ? ('%s (%s)'.format(suf, dev.hostname)) : suf);
				});
			}
		});
		o.validate = function(section_id, value) {
			return validateIpv6Suffix(value);
		};

		o = s.option(form.Value, 'comment', _('Comment'));
		o.optional = true;
		o.modalonly = true;
		o.placeholder = _('Optional notes');

		return m.render().then(function(mapNode) {
			var mapWrapper = E('div', { id: 'opensplit-devices-map' }, mapNode);
			var neighborsContainer = E('div', {});
			var countBadge = E('span', { class: 'os-pill is-muted os-num' }, _('%d devices').format(neighbors.length));

			var searchInput = E('input', {
				type: 'text',
				class: 'cbi-input-text os-search-input',
				placeholder: _('Filter by hostname, MAC, or IP...')
			});

			var redrawNeighbors = function() {
				dom.content(countBadge, _('%d devices').format(neighbors.length));
				dom.content(neighborsContainer, self.renderNeighborsTable(neighbors, m, neighborsContainer, searchInput.value));
			};

			searchInput.addEventListener('input', redrawNeighbors);
			redrawNeighbors();

			var refreshBtn = E('button', {
				class: 'btn cbi-button cbi-button-action',
				click: ui.createHandlerFn(self, function() {
					return callListNeighbors().then(function(freshList) {
						neighbors = Array.isArray(freshList) ? freshList : [];
						redrawNeighbors();
					}).catch(function(err) {
						ui.addNotification(null, E('p', {}, _('Failed to refresh LAN neighbors: %s').format(err.message || err)), 'error');
					});
				})
			}, _('Refresh LAN Neighbors'));

			var quickAddSection = E('div', { class: 'os-panel', style: 'margin-top:20px;' }, [
				E('div', { class: 'os-panel-head' }, [
					E('h3', {}, _('Discovered LAN Devices (Quick-Add)')),
					E('div', { class: 'os-panel-head-meta' }, [
						countBadge
					])
				]),
				E('div', { class: 'os-toolbar' }, [
					searchInput,
					refreshBtn
				]),
				neighborsContainer
			]);

			return E('div', { class: 'os-page' }, [
				mapWrapper,
				quickAddSection
			]);
		});
	}
});
