'use strict';
'require view';
'require rpc';
'require poll';
'require ui';
'require dom';

var callStatus = rpc.declare({
	object: 'opensplit',
	method: 'status',
	expect: {}
});

var callNssCheck = rpc.declare({
	object: 'opensplit',
	method: 'nss_check',
	expect: {}
});

var callUpdateGeo = rpc.declare({
	object: 'opensplit',
	method: 'update_geo',
	params: ['force', 'async'],
	expect: {}
});

var callTestRoute = rpc.declare({
	object: 'opensplit',
	method: 'test_route',
	params: ['target', 'src_ip', 'src_mac', 'port', 'proto'],
	expect: {}
});

var callReload = rpc.declare({
	object: 'opensplit',
	method: 'reload',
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

function formatTimestamp(ts) {
	if (!ts || ts <= 0) {
		return _('Never');
	}
	var d = new Date(ts * 1000);
	if (isNaN(d.getTime())) {
		return String(ts);
	}
	return d.toLocaleString();
}

function formatLatency(val) {
	var n = Number(val);
	if (val === undefined || val === null || isNaN(n) || n < 0) {
		return '-';
	}
	if (n < 10) {
		return (Math.round(n * 10) / 10).toFixed(1) + ' ms';
	}
	return Math.round(n) + ' ms';
}

function formatBytes(bytes) {
	var n = Number(bytes) || 0;
	if (n < 1024) {
		return n + ' B';
	}
	var units = ['KiB', 'MiB', 'GiB', 'TiB'];
	var idx = -1;
	while (n >= 1024 && idx < units.length - 1) {
		n = n / 1024;
		idx++;
	}
	return n.toFixed(2) + ' ' + units[idx];
}

function makePill(text, level, withDot) {
	var cls = 'os-pill is-' + (level || 'muted');
	var children = [];
	if (withDot) {
		children.push(E('span', { class: 'os-pill-dot' }));
	}
	children.push(text);
	return E('span', { class: cls }, children);
}

function formatStackBadge(stack) {
	if (stack === 'ppe-nss') {
		return makePill(_('PPE + NSS'), 'ok', true);
	}
	if (stack === 'nss-ecm') {
		return makePill(_('NSS-ECM'), 'info', true);
	}
	if (stack === 'off') {
		return makePill(_('Disabled'), 'muted', false);
	}
	return makePill(_('Generic'), 'muted', false);
}

function formatGatewayStatusBadge(status) {
	if (status === 'up') {
		return makePill(_('UP'), 'ok', true);
	}
	if (status === 'degraded') {
		return makePill(_('DEGRADED'), 'warn', true);
	}
	if (status === 'down') {
		return makePill(_('DOWN'), 'error', true);
	}
	return makePill(_('DISABLED'), 'muted', false);
}

function formatStackBox(familyLabel, stackInfo, ipAddr, isAuto) {
	if (!stackInfo || !stackInfo.configured) {
		if (isAuto) {
			return E('div', { class: 'os-stack-box' }, [
				E('div', { class: 'os-stack-top' }, [
					E('span', { class: 'os-stack-fam' }, familyLabel),
					makePill(_('AUTO'), 'info', false),
					E('span', { class: 'os-muted', style: 'font-size:0.85em;' }, _('Auto (waiting for neighbor)'))
				])
			]);
		}
		return E('div', { class: 'os-stack-box' }, [
			E('div', { class: 'os-stack-top' }, [
				E('span', { class: 'os-stack-fam' }, familyLabel),
				E('span', { class: 'os-muted', style: 'font-size:0.85em;' }, _('Not configured'))
			])
		]);
	}

	var statusLevel = 'muted';
	var statusLabel = _('UNKNOWN');
	if (stackInfo.status === 'up') {
		statusLevel = 'ok';
		statusLabel = _('UP');
	} else if (stackInfo.status === 'down') {
		statusLevel = 'error';
		statusLabel = _('DOWN');
	}

	var latencyText = (stackInfo.status === 'up')
		? formatLatency(stackInfo.latency_ms)
		: '-';

	var fails = stackInfo.consecutive_fails || 0;
	var okCnt = stackInfo.consecutive_ok || 0;
	var foCnt = stackInfo.failover_count || 0;

	var topRow = [
		E('span', { class: 'os-stack-fam' }, familyLabel),
		makePill(statusLabel, statusLevel, true),
		E('code', { class: 'os-code' }, ipAddr || '-')
	];
	if (isAuto) {
		topRow.push(makePill(_('AUTO'), 'info', false));
	}

	var metricParts = [_('RTT: %s').format(latencyText)];
	if (fails > 0) {
		metricParts.push(_('Fail: %d').format(fails));
	}
	if (foCnt > 0) {
		metricParts.push(_('Failovers: %d').format(foCnt));
	}

	return E('div', { class: 'os-stack-box' }, [
		E('div', { class: 'os-stack-top' }, topRow),
		E('div', { class: 'os-stack-metrics' }, metricParts.join(' · '))
	]);
}

function resolveEffectiveTarget(gwId, gw, gatewaysMap) {
	if (!gw.enabled) {
		return _('Disabled');
	}
	if (gw.status === 'up') {
		return gw.name || gwId;
	}
	var visited = {};
	var current = gw.fallback_gateway || 'direct';
	while (current && current !== 'direct') {
		if (visited[current] || current === gwId) {
			return _('Direct WAN (fallback cycle)');
		}
		visited[current] = true;
		var targetGw = gatewaysMap[current];
		if (targetGw && targetGw.enabled && (targetGw.status === 'up' || targetGw.status === 'degraded')) {
			return _('Failover -> %s (%s)').format(targetGw.name || current, current);
		}
		current = (targetGw && targetGw.fallback_gateway) ? targetGw.fallback_gateway : 'direct';
	}
	return _('Failover -> Direct WAN');
}

function getLatestSwitchTime(gw) {
	var v4Change = (gw.v4 && gw.v4.last_change) ? gw.v4.last_change : 0;
	var v6Change = (gw.v6 && gw.v6.last_change) ? gw.v6.last_change : 0;
	var latest = Math.max(v4Change, v6Change);
	return formatTimestamp(latest);
}

function findCheckById(checks, ids) {
	if (!Array.isArray(checks)) {
		return null;
	}
	for (var i = 0; i < checks.length; i++) {
		if (ids.indexOf(checks[i].id) !== -1) {
			return checks[i];
		}
	}
	return null;
}

return view.extend({
	load: function() {
		return Promise.all([
			callStatus().catch(function() { return {}; }),
			callNssCheck().catch(function() { return {}; })
		]);
	},

	renderHeaderBadges: function(statusData) {
		var running = !!statusData.running;
		var enabled = !!statusData.enabled;
		var nss = statusData.nss || {};

		var serviceBadge;
		if (running) {
			serviceBadge = makePill(_('Running'), 'ok', true);
		} else if (!enabled) {
			serviceBadge = makePill(_('Disabled'), 'muted', false);
		} else {
			serviceBadge = makePill(_('Stopped'), 'error', true);
		}

		return [
			serviceBadge,
			formatStackBadge(nss.detected_stack || 'generic')
		];
	},

	renderTelemetryPanel: function(statusData) {
		var nss = statusData.nss || {};
		var stats = statusData.stats || {};
		var lanPrefixes = Array.isArray(statusData.lan_ipv6_prefixes) ? statusData.lan_ipv6_prefixes : [];

		var directBytes = Number(stats.direct_bytes) || 0;
		var directPackets = Number(stats.direct_packets) || 0;
		var totalGwPackets = 0;
		var totalGwBytes = 0;
		if (stats.gateway_packets) {
			Object.keys(stats.gateway_packets).forEach(function(k) {
				totalGwPackets += Number(stats.gateway_packets[k]) || 0;
			});
		}
		if (stats.gateway_bytes) {
			Object.keys(stats.gateway_bytes).forEach(function(k) {
				totalGwBytes += Number(stats.gateway_bytes[k]) || 0;
			});
		}

		var totalBytes = directBytes + totalGwBytes;
		var directPct = totalBytes > 0 ? Math.round((directBytes / totalBytes) * 100) : 0;
		var gwPct = totalBytes > 0 ? (100 - directPct) : 0;

		var defaultPolicy = statusData.default_policy || 'direct';
		var activePolicy = statusData.active_default_policy || defaultPolicy;
		var policyValNode = [E('code', { class: 'os-code' }, activePolicy)];
		if (activePolicy !== defaultPolicy) {
			policyValNode.push(makePill(_('Active: %s').format(activePolicy), 'warn', false));
		}

		var hwFlows = Number(nss.hw_offload_flows) || 0;
		var wifiActive = !!nss.wifi_nss_active;

		var prefixNodes = lanPrefixes.length > 0
			? lanPrefixes.map(function(p) {
				return E('code', { class: 'os-code' }, p);
			})
			: [E('span', { class: 'os-muted' }, _('None detected'))];

		return E('div', {}, [
			E('div', { class: 'os-kpi-grid' }, [
				E('div', { class: 'os-kpi' }, [
					E('div', { class: 'os-kpi-label' }, _('Direct WAN Traffic')),
					E('div', { class: 'os-kpi-val' }, formatBytes(directBytes)),
					E('div', { class: 'os-kpi-sub' }, _('%d packets').format(directPackets))
				]),
				E('div', { class: 'os-kpi' }, [
					E('div', { class: 'os-kpi-label' }, _('Gateway Split Traffic')),
					E('div', { class: 'os-kpi-val' }, formatBytes(totalGwBytes)),
					E('div', { class: 'os-kpi-sub' }, _('%d packets').format(totalGwPackets))
				]),
				E('div', { class: 'os-kpi' }, [
					E('div', { class: 'os-kpi-label' }, _('Hardware Offloaded Flows')),
					E('div', { class: 'os-kpi-val' }, [
						String(hwFlows),
						makePill(wifiActive ? _('Active') : _('Inactive'), wifiActive ? 'ok' : 'muted', wifiActive)
					])
				]),
				E('div', { class: 'os-kpi' }, [
					E('div', { class: 'os-kpi-label' }, _('Default Policy')),
					E('div', { class: 'os-kpi-val' }, policyValNode),
					E('div', { class: 'os-kpi-sub' }, _('%d rules / %d bypass devices').format(
						Number(stats.rules_count) || 0,
						Number(stats.bypass_devices_count) || 0
					))
				])
			]),
			E('div', { class: 'os-split-strip' }, [
				E('div', { class: 'os-split-bar', title: _('Direct WAN vs Gateway traffic share') }, [
					E('div', { class: 'os-split-seg-direct', style: 'width:' + directPct + '%;' }),
					E('div', { class: 'os-split-seg-gw', style: 'width:' + gwPct + '%;' })
				]),
				E('div', { class: 'os-split-meta' }, [
					E('div', { class: 'os-legend' }, [
						E('span', { class: 'os-legend-item' }, [
							E('span', { class: 'os-legend-swatch', style: 'background:var(--os-ok);' }),
							_('Direct WAN: %d%%').format(directPct)
						]),
						E('span', { class: 'os-legend-item' }, [
							E('span', { class: 'os-legend-swatch', style: 'background:var(--os-accent);' }),
							_('Gateway Split: %d%%').format(gwPct)
						])
					]),
					E('div', { class: 'os-pd-list' }, [
						E('span', {}, _('LAN IPv6 PD Prefixes') + ':')
					].concat(prefixNodes))
				])
			])
		]);
	},

	renderGatewaysList: function(statusData) {
		var gateways = statusData.gateways || {};
		var ids = Object.keys(gateways);

		if (ids.length === 0) {
			return E('div', { class: 'os-empty' },
				_('No gateways active or configured yet. Configure a gateway in the Gateways tab and enable OpenSplit.'));
		}

		var rows = ids.map(function(gwId) {
			var gw = gateways[gwId] || {};
			var topoLabel = gw.topology === 'single-arm' ? _('single-arm') : _('dedicated');
			var routingNodes = [];
			if (gw.status !== 'up') {
				routingNodes.push(E('div', {}, [
					E('span', { class: 'os-muted' }, _('Effective Target') + ': '),
					E('strong', {}, resolveEffectiveTarget(gwId, gw, gateways))
				]));
			}
			return E('div', { class: 'os-gw-row' }, [
				E('div', { class: 'os-gw-head' }, [
					E('div', { class: 'os-gw-id-block' }, [
						E('div', { class: 'os-gw-name' }, [
							E('span', {}, gw.name || gwId),
							formatGatewayStatusBadge(gw.status || 'disabled'),
							E('code', { class: 'os-code' }, gw.iface || '-'),
							E('span', { class: 'os-muted', style: 'font-size:0.84em;font-weight:400;' }, topoLabel)
						])
					]),
					routingNodes.length > 0 ? E('div', { class: 'os-gw-routing' }, routingNodes) : ''
				]),
				E('div', { class: 'os-gw-stacks' }, [
					formatStackBox('IPv4', gw.v4, gw.ipv4, false),
					formatStackBox('IPv6', gw.v6, gw.ipv6, !!gw.ipv6_auto)
				])
			]);
		});

		return E('div', { class: 'os-gw-list' }, rows);
	},

	renderNssDoctor: function(nssData) {
		var stack = nssData.detected_stack || 'generic';
		var overall = nssData.status || 'ok';
		var checks = Array.isArray(nssData.checks) ? nssData.checks : [];
		var wifiActive = !!nssData.wifi_nss_active;

		var flowOffloadCheck = findCheckById(checks, ['fw4_flow_offloading', 'fw4_flow_offloading_conflict']);
		var bridgeNfCheck = findCheckById(checks, ['bridge_nf_call']);
		var wifiCheck = findCheckById(checks, ['wifi_nss_ppe', 'wifi_nss_ecm']);

		var overallLabel = _('Healthy');
		if (overall === 'error') {
			overallLabel = _('Action Required');
		} else if (overall === 'warn') {
			overallLabel = _('Warnings');
		}

		var tileBadge = function(chk, fallbackText, fallbackLevel) {
			if (!chk) {
				return makePill(fallbackText, fallbackLevel, false);
			}
			var lbl = chk.level === 'ok' ? _('OK') : chk.level.toUpperCase();
			return makePill(lbl, chk.level, chk.level === 'ok' || chk.level === 'error');
		};

		var issueChecks = checks.filter(function(chk) {
			return chk.level === 'warn' || chk.level === 'error';
		});

		var renderCheckRow = function(chk) {
			var lvl = chk.level || 'info';
			return E('div', { class: 'os-check-item' }, [
				makePill(lvl.toUpperCase(), lvl, false),
				E('div', { class: 'os-check-content' }, [
					E('div', {}, chk.message || '-'),
					chk.remediation ? E('div', { class: 'os-check-remedy' }, chk.remediation) : ''
				])
			]);
		};

		var guidanceText = stack === 'ppe-nss'
			? _('openwrt-ppe-nss requires fw4 flow_offloading=1 & flow_offloading_hw=1, bridge-nf-call=0, and no NAT66.')
			: (stack === 'nss-ecm'
				? _('Classic qca-nss-ecm requires fw4 flow_offloading=0 & flow_offloading_hw=0 to avoid nf_flow_table conflicts.')
				: _('Standard OpenWrt routing stack detected. OpenSplit never modifies fw4 flowtable or offload flags.'));

		var bodyNodes = [
			E('div', { class: 'os-nss-metrics' }, [
				E('div', { class: 'os-nss-tile' }, [
					E('div', { class: 'os-nss-tile-label' }, _('fw4 flow_offloading_hw')),
					E('div', {}, tileBadge(flowOffloadCheck, _('N/A'), 'muted'))
				]),
				E('div', { class: 'os-nss-tile' }, [
					E('div', { class: 'os-nss-tile-label' }, _('ath11k nss_offload / Wi-Fi NSS')),
					E('div', {}, makePill(wifiActive ? _('Active') : _('Inactive'), wifiActive ? 'ok' : (wifiCheck ? wifiCheck.level : 'muted'), wifiActive))
				]),
				E('div', { class: 'os-nss-tile' }, [
					E('div', { class: 'os-nss-tile-label' }, _('bridge-nf-call Guard')),
					E('div', {}, tileBadge(bridgeNfCheck, _('OK (0)'), 'ok'))
				])
			])
		];

		if (overall !== 'ok') {
			bodyNodes.push(E('div', { class: 'os-nss-guidance' }, guidanceText));
		}

		if (issueChecks.length > 0) {
			bodyNodes.push(E('div', { style: 'margin-bottom:10px;border:1px solid var(--os-border);border-radius:var(--os-radius-sm);' },
				issueChecks.map(renderCheckRow)
			));
		}

		if (checks.length === 0) {
			bodyNodes.push(E('div', { class: 'os-empty' }, _('No NSS audit details reported.')));
		} else {
			bodyNodes.push(E('details', { class: 'os-details' }, [
				E('summary', {}, _('All diagnostic checks (%d)').format(checks.length)),
				E('div', { class: 'os-details-body' }, checks.map(renderCheckRow))
			]));
		}

		var summary = nssData.summary || {};
		var verdictMeta = [makePill(overallLabel, overall, true)];
		if ((Number(summary.warn) || 0) > 0 || (Number(summary.error) || 0) > 0) {
			verdictMeta.push(E('span', { class: 'os-num' }, _('%d OK / %d Warn / %d Error').format(
				Number(summary.ok) || 0,
				Number(summary.warn) || 0,
				Number(summary.error) || 0
			)));
		}

		return {
			meta: verdictMeta,
			body: E('div', {}, bodyNodes)
		};
	},

	renderGeoStatus: function(statusData) {
		var geo = statusData.geo || {};
		var sets = geo.sets || {};
		var setKeys = Object.keys(sets);

		var metaNodes = [
			E('code', { class: 'os-code' }, geo.mirror || 'jsdelivr'),
			geo.dnsmasq_nftset_supported
				? makePill('nftset', 'ok', true)
				: makePill(_('Unsupported'), 'warn', false)
		];

		var bodyNode;
		if (setKeys.length === 0) {
			bodyNode = E('div', { class: 'os-empty' },
				_('No GeoIP/GeoSite sets cached yet. Click "Update Geo Now" to download lists.'));
		} else {
			var tbodyRows = setKeys.sort().map(function(key) {
				var info = sets[key] || {};
				return E('tr', {}, [
					E('td', {}, E('code', { class: 'os-code' }, key)),
					E('td', { class: 'is-right' }, info.v4_count !== undefined ? String(info.v4_count) : '-'),
					E('td', { class: 'is-right' }, info.v6_count !== undefined ? String(info.v6_count) : '-'),
					E('td', { class: 'is-right' }, info.domain_count !== undefined ? String(info.domain_count) : '-')
				]);
			});
			bodyNode = E('div', { class: 'os-table-wrap' }, [
				E('table', { class: 'os-table' }, [
					E('thead', {}, E('tr', {}, [
						E('th', {}, _('Geo Set')),
						E('th', { class: 'is-right' }, _('IPv4 CIDRs')),
						E('th', { class: 'is-right' }, _('IPv6 CIDRs')),
						E('th', { class: 'is-right' }, _('Domains'))
					])),
					E('tbody', {}, tbodyRows)
				])
			]);
		}

		return {
			meta: metaNodes,
			body: bodyNode
		};
	},

	renderRouteTesterResult: function(res) {
		if (!res) {
			return E('div', {});
		}
		if (res.ok === false || res.error) {
			return E('div', { class: 'alert-message warning', style: 'margin-top:12px;' },
				res.error || _('Route test failed'));
		}

		var stageLabels = {
			anti_loop: _('Gateway Anti-Loop'),
			local_reserved: _('Local / Reserved / LAN PD'),
			bypass_device: _('Per-Device Direct Bypass'),
			rule: _('Split-Routing Rule'),
			default_policy: _('Default Policy')
		};

		var effectiveText = res.effective_action === 'direct'
			? _('Direct WAN')
			: (res.effective_gateway || res.effective_action || '-');

		var configuredText = res.configured_action === 'direct'
			? _('Direct WAN')
			: (res.configured_gateway || res.configured_action || '-');

		return E('div', { class: 'os-route-result' }, [
			E('div', { class: 'os-route-path' }, [
				E('code', { class: 'os-code' }, res.target || '-'),
				E('span', { class: 'os-route-arrow' }, '→'),
				E('code', { class: 'os-code' }, res.resolved_ip || '-'),
				res.family ? makePill(res.family.toUpperCase(), 'info', false) : '',
				E('span', { class: 'os-route-arrow' }, '→'),
				makePill(stageLabels[res.matched_stage] || res.matched_stage || '-', 'info', false),
				E('span', { class: 'os-route-arrow' }, '→'),
				E('strong', {}, effectiveText),
				res.failover_active ? makePill(_('Failover Active'), 'warn', true) : makePill(_('Normal'), 'ok', true)
			]),
			E('div', { class: 'os-kv-grid' }, [
				E('div', { class: 'os-kv-item' }, [
					E('span', { class: 'os-kv-label' }, _('Matched Stage / Rule')),
					E('code', { class: 'os-code' }, res.matched_rule || '-')
				]),
				E('div', { class: 'os-kv-item' }, [
					E('span', { class: 'os-kv-label' }, _('Configured Target')),
					E('code', { class: 'os-code' }, configuredText)
				]),
				E('div', { class: 'os-kv-item' }, [
					E('span', { class: 'os-kv-label' }, _('fwmark / Routing Table')),
					E('div', {}, [
						E('code', { class: 'os-code' }, res.fwmark || '0x0'),
						' / ',
						E('code', { class: 'os-code' }, res.rt_table ? String(res.rt_table) : 'main')
					])
				]),
				E('div', { class: 'os-kv-item is-full' }, [
					E('span', { class: 'os-kv-label' }, _('Kernel Route Path')),
					E('code', { class: 'os-code' }, res.kernel_route || '-')
				])
			])
		]);
	},

	render: function(data) {
		ensureStylesheet();
		var self = this;
		var initialStatus = data[0] || {};
		var initialNss = data[1] || {};

		var headerBadgesEl = E('div', { style: 'display:inline-flex;flex-wrap:wrap;align-items:center;gap:8px;' },
			this.renderHeaderBadges(initialStatus));
		var telemetryEl = E('div', {}, this.renderTelemetryPanel(initialStatus));
		var gatewaysEl = E('div', {}, this.renderGatewaysList(initialStatus));

		var nssInit = this.renderNssDoctor(initialNss);
		var nssMetaEl = E('div', { class: 'os-panel-head-meta' }, nssInit.meta);
		var nssBodyEl = E('div', { class: 'os-panel-body' }, nssInit.body);

		var geoInit = this.renderGeoStatus(initialStatus);
		var geoMetaEl = E('div', { class: 'os-panel-head-meta' }, geoInit.meta);
		var geoBodyEl = E('div', { class: 'os-panel-body is-flush' }, geoInit.body);

		var testResultContainer = E('div', {});

		var refreshStatus = function() {
			return callStatus().then(function(st) {
				var s = st || {};
				dom.content(headerBadgesEl, self.renderHeaderBadges(s));
				dom.content(telemetryEl, self.renderTelemetryPanel(s));
				dom.content(gatewaysEl, self.renderGatewaysList(s));
				var g = self.renderGeoStatus(s);
				dom.content(geoMetaEl, g.meta);
				dom.content(geoBodyEl, g.body);
			}).catch(function() {});
		};

		var refreshNss = function() {
			return callNssCheck().then(function(nss) {
				var n = self.renderNssDoctor(nss || {});
				dom.content(nssMetaEl, n.meta);
				dom.content(nssBodyEl, n.body);
			}).catch(function() {});
		};

		var updateGeoBtn = E('button', {
			class: 'btn cbi-button cbi-button-action',
			click: ui.createHandlerFn(this, function() {
				return callUpdateGeo(true, true).then(function(res) {
					var ok = res && res.ok !== false;
					ui.addNotification(null, E('p', {}, (res && res.message) || _('Geo update triggered.')), ok ? 'info' : 'warning');
					return refreshStatus();
				}).catch(function(err) {
					ui.addNotification(null, E('p', {}, _('Failed to update Geo lists: %s').format(err.message || err)), 'error');
				});
			})
		}, _('Update Geo Now'));

		var reloadBtn = E('button', {
			class: 'btn cbi-button cbi-button-apply',
			click: ui.createHandlerFn(this, function() {
				return callReload().then(function(res) {
					var ok = res && res.ok !== false;
					ui.addNotification(null, E('p', {}, (res && res.message) || _('OpenSplit reloaded.')), ok ? 'info' : 'warning');
					return Promise.all([refreshStatus(), refreshNss()]);
				}).catch(function(err) {
					ui.addNotification(null, E('p', {}, _('Failed to reload OpenSplit: %s').format(err.message || err)), 'error');
				});
			})
		}, _('Reload Service'));

		var nssRefreshBtn = E('button', {
			class: 'btn cbi-button cbi-button-neutral',
			click: ui.createHandlerFn(this, function() {
				return refreshNss();
			})
		}, _('Refresh NSS Audit'));

		var targetInput = E('input', {
			type: 'text',
			class: 'cbi-input-text os-input-primary',
			placeholder: '8.8.8.8 / 2606:4700:4700::1111 / openai.com'
		});
		var srcIpInput = E('input', {
			type: 'text',
			class: 'cbi-input-text',
			placeholder: _('Optional Source IP')
		});
		var srcMacInput = E('input', {
			type: 'text',
			class: 'cbi-input-text',
			placeholder: _('Optional Source MAC')
		});
		var protoSelect = E('select', { class: 'cbi-input-select' }, [
			E('option', { value: 'tcp' }, 'TCP'),
			E('option', { value: 'udp' }, 'UDP'),
			E('option', { value: 'icmp' }, 'ICMP'),
			E('option', { value: 'all' }, 'ALL')
		]);
		var portInput = E('input', {
			type: 'number',
			class: 'cbi-input-text',
			placeholder: _('Port'),
			min: '1',
			max: '65535'
		});

		var runRouteTest = function() {
			var target = (targetInput.value || '').trim();
			if (!target) {
				dom.content(testResultContainer, E('div', { class: 'alert-message warning', style: 'margin-top:12px;' },
					_('Please enter a destination IPv4, IPv6, or domain name.')));
				return Promise.resolve();
			}
			var srcIp = (srcIpInput.value || '').trim();
			var srcMac = (srcMacInput.value || '').trim();
			var proto = protoSelect.value || 'tcp';
			var portNum = parseInt(portInput.value, 10);
			if (isNaN(portNum) || portNum < 1 || portNum > 65535) {
				portNum = 0;
			}
			return callTestRoute(target, srcIp, srcMac, portNum, proto).then(function(res) {
				dom.content(testResultContainer, self.renderRouteTesterResult(res));
			}).catch(function(err) {
				dom.content(testResultContainer, E('div', { class: 'alert-message warning', style: 'margin-top:12px;' },
					_('Route test error: %s').format(err.message || err)));
			});
		};

		var testBtn = E('button', {
			class: 'btn cbi-button cbi-button-action',
			click: ui.createHandlerFn(this, runRouteTest)
		}, _('Test Route'));

		targetInput.addEventListener('keydown', function(ev) {
			if (ev.key === 'Enter') {
				ev.preventDefault();
				testBtn.click();
			}
		});

		poll.add(refreshStatus, 5);

		return E('div', { class: 'cbi-map os-page' }, [
			E('div', { class: 'os-header' }, [
				E('div', { class: 'os-header-title-row' }, [
					E('h2', {}, _('OpenSplit Overview')),
					headerBadgesEl
				]),
				E('div', { class: 'os-actions' }, [
					updateGeoBtn,
					reloadBtn,
					nssRefreshBtn
				])
			]),

			E('div', { class: 'os-panel' }, [
				E('div', { class: 'os-panel-head' }, [
					E('h3', {}, _('Service & Runtime Status'))
				]),
				telemetryEl
			]),

			E('div', { class: 'os-panel' }, [
				E('div', { class: 'os-panel-head' }, [
					E('h3', {}, _('Gateway Health & Dual-Stack Failover'))
				]),
				gatewaysEl
			]),

			E('div', { class: 'os-two-col' }, [
				E('div', { class: 'os-panel' }, [
					E('div', { class: 'os-panel-head' }, [
						E('h3', {}, _('Qualcomm NSS / Wi-Fi NSS Health Doctor')),
						nssMetaEl
					]),
					nssBodyEl
				]),
				E('div', { class: 'os-panel' }, [
					E('div', { class: 'os-panel-head' }, [
						E('h3', {}, _('GeoIP / GeoSite Database')),
						geoMetaEl
					]),
					geoBodyEl
				])
			]),

			E('div', { class: 'os-panel' }, [
				E('div', { class: 'os-panel-head' }, [
					E('h3', {}, _('Interactive Route Tester'))
				]),
				E('div', { class: 'os-panel-body' }, [
					E('div', { class: 'os-tester-bar' }, [
						targetInput,
						protoSelect,
						portInput,
						testBtn
					]),
					E('details', { class: 'os-details os-tester-adv' }, [
						E('summary', {}, _('Optional source filters (Source IP / Source MAC)')),
						E('div', { class: 'os-tester-adv-row' }, [
							srcIpInput,
							srcMacInput
						])
					]),
					testResultContainer
				])
			])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
