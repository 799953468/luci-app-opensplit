'use strict';
'require baseclass';
'require view';
'require rpc';
'require uci';
'require ui';

var OPENSPLIT_JS_VER = '__OPENSPLIT_JS_VER__';
var OPENSPLIT_CSS_VER = '__OPENSPLIT_CSS_VER__';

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

var callResolveGatewayV6 = rpc.declare({
	object: 'opensplit',
	method: 'resolve_gateway_v6',
	params: ['ipv4', 'iface', 'mac'],
	expect: {}
});

var callListNeighbors = rpc.declare({
	object: 'opensplit',
	method: 'list_neighbors',
	expect: { devices: [] }
});

var callLogs = rpc.declare({
	object: 'opensplit',
	method: 'logs',
	params: ['lines', 'source'],
	expect: {}
});

var callTelemetry = rpc.declare({
	object: 'opensplit',
	method: 'telemetry',
	expect: {}
});

var callFlows = rpc.declare({
	object: 'opensplit',
	method: 'flows',
	params: ['src_ip', 'bucket', 'offload', 'limit'],
	expect: {}
});

var callReload = rpc.declare({
	object: 'opensplit',
	method: 'reload',
	expect: {}
});

var callNetworkDump = rpc.declare({
	object: 'network.interface',
	method: 'dump',
	expect: { interface: [] }
});

function versionedResource(relPath, ver) {
	var base = L.resource(relPath);
	if (!ver || ver.indexOf('__OPENSPLIT_') === 0) {
		return base;
	}
	return base + (base.indexOf('?') === -1 ? '?v=' : '&v=') + encodeURIComponent(ver);
}

function loadOpenSplitUiBundle() {
	if (window.OpenSplitUI && typeof window.OpenSplitUI.mount === 'function') {
		return Promise.resolve(window.OpenSplitUI);
	}
	if (window.__opensplitUiPromise) {
		return window.__opensplitUiPromise;
	}
	window.__opensplitUiPromise = new Promise(function(resolve, reject) {
		var script = document.createElement('script');
		script.src = versionedResource('opensplit/opensplit-ui.js', OPENSPLIT_JS_VER);
		script.async = true;
		script.onload = function() {
			if (window.OpenSplitUI && typeof window.OpenSplitUI.mount === 'function') {
				resolve(window.OpenSplitUI);
			} else {
				reject(new Error('OpenSplitUI bundle loaded but mount() was not exported.'));
			}
		};
		script.onerror = function() {
			window.__opensplitUiPromise = null;
			reject(new Error('Failed to load OpenSplit UI bundle (opensplit-ui.js).'));
		};
		document.head.appendChild(script);
	});
	return window.__opensplitUiPromise;
}

function detectLuciLang() {
	if (typeof L !== 'undefined' && L.env && L.env.lang) {
		return String(L.env.lang);
	}
	if (typeof _ === 'function' && _('Overview') !== 'Overview') {
		return 'zh-CN';
	}
	return (document.documentElement && document.documentElement.lang) || 'en';
}

function detectLuciDark() {
	var root = document.documentElement;
	if (root && root.getAttribute('data-darkmode') === 'true') {
		return true;
	}
	if (root && root.getAttribute('data-darkmode') === 'false') {
		return false;
	}
	if (window.matchMedia) {
		return window.matchMedia('(prefers-color-scheme: dark)').matches;
	}
	return false;
}

var VALID_PAGES = {
	overview: true,
	general: true,
	gateways: true,
	rules: true,
	devices: true
};

function resolveInitialPage(fallbackPage) {
	try {
		if (typeof window !== 'undefined' && window.location) {
			var hash = String(window.location.hash || '').replace(/^#\/?/, '').trim();
			if (hash && VALID_PAGES[hash]) {
				return hash;
			}
			if (typeof URLSearchParams === 'function' && window.location.search) {
				var q = new URLSearchParams(window.location.search).get('page');
				if (q && VALID_PAGES[q]) {
					return q;
				}
			}
		}
	} catch (e) {
		// Ignore location parsing errors
	}
	return (fallbackPage && VALID_PAGES[fallbackPage]) ? fallbackPage : 'overview';
}

function buildBridge(page) {
	return {
		page: resolveInitialPage(page),
		lang: detectLuciLang(),
		isDark: detectLuciDark(),
		navigate: function(nextPage) {
			try {
				if (window.history && typeof window.history.replaceState === 'function' && typeof L !== 'undefined' && typeof L.url === 'function') {
					var baseUrl = L.url('admin/services/opensplit');
					var hash = (nextPage && VALID_PAGES[nextPage] && nextPage !== 'overview')
						? ('#' + encodeURIComponent(nextPage))
						: '';
					window.history.replaceState(null, '', baseUrl + hash);
				}
			} catch (e) {
				// Ignore history errors
			}
		},
		notifyChanges: function() {
			try {
				if (ui && ui.changes && typeof ui.changes.init === 'function') {
					ui.changes.init();
				}
			} catch (e) {
				// Ignore
			}
		},
		rpc: {
			status: function() {
				return callStatus();
			},
			nssCheck: function() {
				return callNssCheck();
			},
			updateGeo: function(force, asyncMode) {
				return callUpdateGeo(!!force, asyncMode !== false);
			},
			testRoute: function(req) {
				return callTestRoute(
					req.target || '',
					req.src_ip || '',
					req.src_mac || '',
					req.port || 0,
					req.proto || 'tcp'
				);
			},
			resolveGatewayV6: function(ipv4, iface, mac) {
				return callResolveGatewayV6(ipv4 || '', iface || '', mac || '');
			},
			listNeighbors: function() {
				return callListNeighbors();
			},
			logs: function(lines, source) {
				return callLogs(lines || 150, source || 'all');
			},
			telemetry: function() {
				return callTelemetry();
			},
			flows: function(req) {
				var r = req || {};
				return callFlows(
					r.src_ip || '',
					r.bucket || 'all',
					r.offload || 'all',
					r.limit || 80
				);
			},
			reload: function() {
				return callReload();
			},
			networkDump: function() {
				return callNetworkDump();
			}
		},
		uci: {
			load: function(pkg) { return uci.load(pkg); },
			unload: function(pkg) { return uci.unload(pkg); },
			sections: function(pkg, type) { return uci.sections(pkg, type); },
			get: function(pkg, sid, opt) { return uci.get(pkg, sid, opt); },
			set: function(pkg, sid, opt, val) { return uci.set(pkg, sid, opt, val); },
			unset: function(pkg, sid, opt) { return uci.unset(pkg, sid, opt); },
			add: function(pkg, type, name) { return uci.add(pkg, type, name); },
			remove: function(pkg, sid) { return uci.remove(pkg, sid); },
			save: function() { return uci.save(); },
			apply: function(timeout) { return uci.apply(timeout); },
			changes: function() { return uci.changes(); }
		}
	};
}

return baseclass.extend({
	createView: function(page) {
		return view.extend({
			load: function() {
				return loadOpenSplitUiBundle().catch(function(err) {
					return { __loadError: err };
				});
			},

			render: function(bundleOrError) {
				if (!bundleOrError || bundleOrError.__loadError) {
					var msg = (bundleOrError && bundleOrError.__loadError && bundleOrError.__loadError.message)
						? bundleOrError.__loadError.message
						: 'Failed to initialize OpenSplit UI.';
					return E('div', { class: 'alert-message error' }, msg);
				}

				var host = E('div', { class: 'opensplit-luci-host' });
				bundleOrError.mount(host, buildBridge(page), {
					cssUrl: versionedResource('opensplit/opensplit-ui.css', OPENSPLIT_CSS_VER)
				});
				return host;
			},

			handleSaveApply: null,
			handleSave: null,
			handleReset: null
		});
	}
});
