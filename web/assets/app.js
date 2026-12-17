'use strict';

/* ---------------------------------------------------------------------------
 * SSRF Signal console
 * A dependency-free admin UI for the out-of-band request receiver.
 * ------------------------------------------------------------------------- */

const STATUS_META = {
  new: { label: '待研判', cls: 'status-new' },
  interesting: { label: '值得关注', cls: 'status-interesting' },
  confirmed: { label: '已确认', cls: 'status-confirmed' },
  false_positive: { label: '误报', cls: 'status-false-positive' },
  ignored: { label: '已忽略', cls: 'status-ignored' },
};

const LEVEL_ORDER = ['DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL'];
const METHOD_CLASSES = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD', 'TRACE', 'TCP']);
const SENSITIVE_HEADERS = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
  'x-api-key',
]);
const ACTION_LABELS = {
  'auth.login': '登录成功',
  'auth.login_failed': '登录失败',
  'auth.login_blocked': '登录限流',
  'auth.logout': '退出登录',
  'admin.create': '创建管理员',
  'admin.created': '从环境创建管理员',
  'admin.enabled': '启用管理员',
  'admin.disabled': '禁用管理员',
  'admin.password_updated': '管理员密码更新',
  'admin.delete': '删除管理员',
  'token.create': '创建令牌',
  'token.revoke': '吊销令牌',
  'request.update': '更新研判',
  'request.delete': '删除记录',
  'requests.export': '导出记录',
  'settings.update': '更新运行配置',
  'settings.reset': '恢复运行配置默认值',
};
const NAV = [
  { route: 'overview', label: '概览', icon: 'overview' },
  { route: 'requests', label: '捕获记录', icon: 'requests' },
  { route: 'tokens', label: '访问令牌', icon: 'tokens' },
  { route: 'admins', label: '管理员', icon: 'users' },
  { route: 'logs', label: '日志与审计', icon: 'logs' },
  { route: 'system', label: '系统设置', icon: 'system' },
];
const ROUTE_TITLES = {
  overview: '概览',
  requests: '捕获记录',
  tokens: '访问令牌',
  admins: '管理员',
  logs: '日志与审计',
  system: '系统设置',
};
const ICONS = {
  overview: '<circle cx="12" cy="12" r="8"/><path d="M12 4v3M12 17v3M4 12h3M17 12h3"/><circle cx="12" cy="12" r="2.2" fill="currentColor" stroke="none"/>',
  requests: '<path d="M4 6h16M4 12h16M4 18h10"/><path d="M18 15l2 2-2 2"/>',
  tokens: '<circle cx="8" cy="15" r="4"/><path d="M11 12l8-8M16 7l2 2M14 9l2 2"/>',
  users: '<circle cx="9" cy="8" r="3"/><path d="M3 20c0-3.3 2.7-6 6-6s6 2.7 6 6"/><path d="M16 5.5a3 3 0 0 1 0 5.8M17.5 14.2c2.1.8 3.5 2.8 3.5 5.3"/>',
  logs: '<path d="M5 4h14v16H5z"/><path d="M8 8h8M8 12h8M8 16h5"/>',
  system: '<path d="M5 7h14M5 12h14M5 17h14"/><circle cx="9" cy="7" r="1.3" fill="currentColor" stroke="none"/><circle cx="15" cy="12" r="1.3" fill="currentColor" stroke="none"/><circle cx="10" cy="17" r="1.3" fill="currentColor" stroke="none"/>',
  logout: '<path d="M10 5H6a1 1 0 0 0-1 1v12a1 1 0 0 0 1 1h4"/><path d="M14 8l4 4-4 4M18 12H9"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  refresh: '<path d="M20 11a8 8 0 0 0-14-4L4 9"/><path d="M4 4v5h5"/><path d="M4 13a8 8 0 0 0 14 4l2-2"/><path d="M20 20v-5h-5"/>',
  download: '<path d="M12 4v11"/><path d="M8 11l4 4 4-4"/><path d="M5 19h14"/>',
  copy: '<rect x="8" y="8" width="11" height="11" rx="2"/><path d="M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2"/>',
  x: '<path d="M6 6l12 12M18 6L6 18"/>',
  chevronLeft: '<path d="M14 6l-6 6 6 6"/>',
  chevronRight: '<path d="M10 6l6 6-6 6"/>',
  search: '<circle cx="11" cy="11" r="6"/><path d="M16 16l4 4"/>',
  trash: '<path d="M4 7h16M9 7V5h6v2M7 7l1 13h8l1-13M10 11v5M14 11v5"/>',
  lock: '<rect x="5" y="10" width="14" height="10" rx="2"/><path d="M8 10V8a4 4 0 0 1 8 0v2"/>',
  eye: '<path d="M2 12s3.5-6 10-6 10 6 10 6-3.5 6-10 6S2 12 2 12z"/><circle cx="12" cy="12" r="2.5"/>',
  terminal: '<path d="M5 7l4 5-4 5M12 17h7"/>',
  alert: '<path d="M12 4l9 16H3z"/><path d="M12 10v5M12 18h.01"/>',
  shield: '<path d="M12 3l7 3v6c0 4-3 7-7 9-4-2-7-5-7-9V6z"/><path d="M9 12l2 2 4-4"/>',
  check: '<path d="M5 12l4 4L19 6"/>',
  clock: '<circle cx="12" cy="12" r="8"/><path d="M12 8v5l3 2"/>',
  hash: '<path d="M9 4L7 20M17 4l-2 16M4 9h16M3 15h16"/>',
  globe: '<circle cx="12" cy="12" r="8"/><path d="M4 12h16M12 4c3 3 3 13 0 16M12 4c-3 3-3 13 0 16"/>',
  arrowUpRight: '<path d="M7 17L17 7M9 7h8v8"/>',
  layers: '<path d="M12 3l9 5-9 5-9-5z"/><path d="M3 13l9 5 9-5"/><path d="M3 17l9 5 9-5"/>',
  filter: '<path d="M4 5h16l-6 8v6l-4 2v-8z"/>',
};

const BRAND_MARK = `
  <svg class="brand-svg" viewBox="0 0 24 24" aria-hidden="true">
    <path d="M12 2.8 4.8 5.7v6.1c0 4.2 2.9 7.4 7.2 9.4 4.3-2 7.2-5.2 7.2-9.4V5.7z" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round"/>
    <path d="M8.7 12.1 11 14.4l4.3-4.9" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>
  </svg>
`;

const state = {
  user: null,
  csrf: '',
  version: '2.0.0',
  route: 'overview',
  filters: defaultFilters(),
  offset: 0,
  limit: 50,
  list: null,
  listSignature: null,
  listSeq: 0,
  listLoading: false,
  requestsAuto: true,
  requestsTimer: null,
  suggestions: null,
  overviewSeq: 0,
  stats: null,
  detailId: null,
  detailSeq: 0,
  tokens: null,
  tokensSeq: 0,
  admins: [],
  adminsSeq: 0,
  logTab: 'app',
  logs: {
    file: 'app.log',
    level: '',
    q: '',
    auto: true,
    limit: 200,
    offset: 0,
    entries: [],
    files: [],
    total: 0,
    hasMore: false,
    loading: false,
    timer: null,
    debounce: null,
  },
  audit: {
    entries: [],
    total: 0,
    hasMore: false,
    loading: false,
    limit: 100,
  },
  system: null,
  settings: null,
};

/* ---------------------------------------------------------------------------
 * Escape
 * ------------------------------------------------------------------------- */
const ESCAPE_LOOKUP = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (character) => ESCAPE_LOOKUP[character]);
}
function attr(value) {
  return esc(value).replace(/\n/g, '&#10;').replace(/\r/g, '&#13;');
}
function pad2(value) {
  return String(value).padStart(2, '0');
}
function fmtTime(ms, seconds = false) {
  if (ms === null || ms === undefined || Number.isNaN(Number(ms))) return '—';
  const date = new Date(Number(ms));
  if (Number.isNaN(date.getTime())) return '—';
  const day = `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-${pad2(date.getDate())}`;
  const time = `${pad2(date.getHours())}:${pad2(date.getMinutes())}${seconds ? ':' + pad2(date.getSeconds()) : ''}`;
  return `${day} ${time}`;
}
function fmtShort(ms) {
  if (!ms) return '—';
  const date = new Date(Number(ms));
  return `${pad2(date.getMonth() + 1)}-${pad2(date.getDate())} ${pad2(date.getHours())}:${pad2(date.getMinutes())}`;
}
function fmtRelative(ms) {
  if (!ms) return '—';
  const delta = Date.now() - Number(ms);
  const seconds = Math.floor(delta / 1000);
  if (seconds < 10) return '刚刚';
  if (seconds < 60) return `${seconds} 秒前`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes} 分钟前`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours} 小时前`;
  return fmtShort(ms);
}
function toLocalInput(ms) {
  if (ms === null || ms === undefined) return '';
  const date = new Date(Number(ms));
  if (Number.isNaN(date.getTime())) return '';
  return `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-${pad2(date.getDate())}T${pad2(date.getHours())}:${pad2(date.getMinutes())}`;
}
function fromLocalInput(value) {
  if (!value) return null;
  const parsed = new Date(value).getTime();
  return Number.isFinite(parsed) ? parsed : null;
}
function fmtBytes(bytes) {
  const value = Number(bytes || 0);
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`;
  return `${(value / 1024 / 1024).toFixed(2)} MB`;
}
function fmtNumber(value) {
  return new Intl.NumberFormat('zh-CN').format(Number(value || 0));
}
function fmtDuration(ms) {
  if (!ms) return '—';
  const seconds = Math.max(0, Math.floor(Number(ms) / 1000));
  if (seconds < 60) return `${seconds}s`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h`;
  return `${Math.floor(seconds / 86400)}d`;
}
function shorten(value, limit = 64) {
  const text = String(value ?? '');
  return text.length > limit ? text.slice(0, limit - 1) + '…' : text;
}
function icon(name, size = 18) {
  return `<svg class="icon" width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONS[name] || ''}</svg>`;
}
function statusMeta(value) {
  return STATUS_META[value] || { label: String(value || '未知'), cls: 'status-unknown' };
}
function statusBadge(value) {
  const meta = statusMeta(value);
  return `<span class="badge ${meta.cls}"><span class="badge-dot"></span>${esc(meta.label)}</span>`;
}
function methodBadge(method) {
  const upper = String(method || 'GET').toUpperCase();
  const cls = METHOD_CLASSES.has(upper) ? `method-${upper.toLowerCase()}` : 'method-other';
  return `<span class="method ${cls}">${esc(upper)}</span>`;
}
function levelBadge(level) {
  const upper = String(level || 'INFO').toUpperCase();
  const cls = LEVEL_ORDER.includes(upper) ? `level-${upper.toLowerCase()}` : 'level-info';
  return `<span class="level-badge ${cls}">${esc(upper)}</span>`;
}
function scopeBadge(scope) {
  const labels = { read: '只读', triage: '处置' };
  return `<span class="scope-badge">${esc(labels[scope] || scope)}</span>`;
}

/* ---------------------------------------------------------------------------
 * API access
 * ------------------------------------------------------------------------- */
class ApiError extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

async function api(path, options = {}) {
  const method = options.method || 'GET';
  const headers = Object.assign({ Accept: 'application/json' }, options.headers || {});
  const init = { method, headers, credentials: 'same-origin' };
  if (options.body !== undefined) {
    init.body = JSON.stringify(options.body);
    headers['Content-Type'] = 'application/json';
  }
  if (!['GET', 'HEAD'].includes(method) && state.csrf) {
    headers['X-CSRF-Token'] = state.csrf;
  }
  if (options.signal) init.signal = options.signal;
  const response = await fetch('./' + String(path).replace(/^\/+/, ''), init);
  const contentType = response.headers.get('content-type') || '';
  let data = null;
  if (contentType.includes('application/json')) {
    try { data = await response.json(); } catch (_error) { data = null; }
  }
  if (!response.ok) {
    const message = data && data.error && data.error.message
      ? data.error.message
      : `请求失败 (HTTP ${response.status})`;
    const code = data && data.error && data.error.code ? data.error.code : 'http_error';
    if (response.status === 401 && (String(path).startsWith('api/v1') || String(path).startsWith('api/admin'))) {
      state.user = null;
      renderLogin('会话已过期，请重新登录。');
    }
    throw new ApiError(response.status, code, message);
  }
  return data;
}

function defaultFilters() {
  return {
    fromMs: null,
    toMs: null,
    tag: '',
    ua: '',
    ip: '',
    ipScope: 'client',
    method: '',
    status: '',
    transport: '',
    path: '',
    q: '',
    sort: 'newest',
  };
}

function buildRequestQuery(includePaging = true) {
  const params = new URLSearchParams();
  const filters = state.filters;
  if (filters.fromMs !== null && filters.fromMs !== undefined) params.set('from', String(filters.fromMs));
  if (filters.toMs !== null && filters.toMs !== undefined) params.set('to', String(filters.toMs));
  if (filters.tag) params.set('tag', filters.tag);
  if (filters.ua) params.set('ua', filters.ua);
  if (filters.ip) {
    params.set('ip', filters.ip);
    params.set('ip_scope', filters.ipScope || 'client');
  }
  if (filters.method) params.set('method', filters.method);
  if (filters.status) params.set('status', filters.status);
  if (filters.transport) params.set('transport', filters.transport);
  if (filters.path) params.set('path', filters.path);
  if (filters.q) params.set('q', filters.q);
  params.set('sort', filters.sort || 'newest');
  if (includePaging) {
    params.set('limit', String(state.limit));
    params.set('offset', String(state.offset));
  }
  return params;
}

/* ---------------------------------------------------------------------------
 * Toasts, overlays and confirmations
 * ------------------------------------------------------------------------- */
function showToast(message, type = 'info') {
  let region = document.getElementById('toast-region');
  if (!region) return;
  const toast = document.createElement('div');
  toast.className = `toast toast-${type}`;
  toast.innerHTML = `${type === 'error' ? icon('alert', 16) : type === 'success' ? icon('check', 16) : icon('terminal', 16)}<span>${esc(message)}</span>`;
  region.appendChild(toast);
  window.setTimeout(() => {
    toast.classList.add('toast-out');
    window.setTimeout(() => toast.remove(), 220);
  }, 3800);
}

let overlayElement = null;

function openOverlay(kind, html, onMount) {
  closeOverlay();
  const wrapper = document.createElement('div');
  wrapper.id = 'overlay';
  wrapper.className = `overlay overlay-${kind}`;
  wrapper.innerHTML = kind === 'drawer'
    ? `<aside class="drawer" role="dialog" aria-modal="true">${html}</aside>`
    : `<div class="modal-card" role="dialog" aria-modal="true">${html}</div>`;
  wrapper.addEventListener('mousedown', (event) => {
    if (event.target === wrapper) closeOverlay();
  });
  document.body.appendChild(wrapper);
  document.body.classList.add('has-overlay');
  overlayElement = wrapper;
  const focusable = wrapper.querySelector('input, select, textarea, button, [href], [tabindex]:not([tabindex="-1"])');
  if (focusable) window.setTimeout(() => focusable.focus(), 40);
  if (typeof onMount === 'function') onMount(wrapper);
  return wrapper;
}

function closeOverlay() {
  if (overlayElement) {
    overlayElement.remove();
    overlayElement = null;
  }
  document.body.classList.remove('has-overlay');
}

function setOverlayContent(html) {
  if (!overlayElement) return;
  const target = overlayElement.querySelector('.drawer') || overlayElement.querySelector('.modal-card');
  if (target) target.innerHTML = html;
}

function confirmDialog(options) {
  const title = esc(options.title || '请确认');
  const message = options.message || '';
  const confirmLabel = esc(options.confirmLabel || '确认');
  const danger = options.danger !== false;
  return new Promise((resolve) => {
    openOverlay('modal', `
      <div class="modal-head">
        <div>
          <p class="kicker">确认操作</p>
          <h2 class="modal-title">${title}</h2>
        </div>
        <button class="icon-btn" type="button" data-action="close-overlay" aria-label="关闭">${icon('x')}</button>
      </div>
      <div class="modal-body"><p class="modal-copy">${esc(message)}</p></div>
      <div class="modal-foot">
        <button class="btn btn-ghost" type="button" id="confirm-cancel">取消</button>
        <button class="btn ${danger ? 'btn-danger' : 'btn-primary'}" type="button" id="confirm-ok">${confirmLabel}</button>
      </div>
    `, (wrapper) => {
      wrapper.querySelector('#confirm-cancel').addEventListener('click', () => { closeOverlay(); resolve(false); });
      wrapper.querySelector('#confirm-ok').addEventListener('click', () => { closeOverlay(); resolve(true); });
    });
  });
}

/* ---------------------------------------------------------------------------
 * Session and shell
 * ------------------------------------------------------------------------- */
function hydrateSession(data) {
  state.user = data.user;
  state.csrf = data.csrf_token || '';
  state.version = data.version || state.version;
}

async function boot() {
  bindGlobalEvents();
  window.addEventListener('hashchange', () => {
    if (state.user) handleRoute();
  });
  try {
    const response = await fetch('./api/auth/me', { credentials: 'same-origin' });
    const data = await response.json();
    if (data.authenticated) {
      hydrateSession(data);
      renderShell();
      handleRoute();
    } else {
      renderLogin();
    }
  } catch (_error) {
    renderLogin('无法连接接收器，请确认服务正在运行。');
  }
}

function renderLogin(message = '') {
  stopLogTimer();
  stopRequestsTimer();
  closeOverlay();
  state.user = null;
  state.csrf = '';
  document.title = '登录 · SSRF Signal';
  const app = document.getElementById('app');
  app.innerHTML = `
    <div class="login-page">
      <div class="login-card">
        <div class="login-heading">
          <span class="brand-svg-wrap">${BRAND_MARK}</span>
          <div>
            <h1 class="login-title">登录 SSRF Signal</h1>
            <p class="login-subtitle">SSRF 回连日志与研判平台</p>
          </div>
        </div>
        <form class="login-form" data-form="login" novalidate>
          <div class="form-group">
            <label for="login-username">用户名</label>
            <input id="login-username" class="input" name="username" type="text" autocomplete="username" maxlength="64" required autofocus>
          </div>
          <div class="form-group">
            <label for="login-password">密码</label>
            <input id="login-password" class="input" name="password" type="password" autocomplete="current-password" maxlength="512" required>
          </div>
          <p class="form-error" id="login-error" ${message ? '' : 'hidden'} role="alert">${esc(message)}</p>
          <button class="btn btn-primary btn-wide" type="submit" id="login-submit">登录</button>
        </form>
        <p class="login-note">会话通过 HttpOnly Cookie 保护。</p>
        <p class="login-foot">SSRF Signal · 自托管 SSRF 回连日志平台</p>
      </div>
    </div>
  `;
  const username = document.getElementById('login-username');
  if (username) username.focus();
}

async function submitLogin(form) {
  const formData = new FormData(form);
  const username = String(formData.get('username') || '').trim();
  const password = String(formData.get('password') || '');
  const errorBox = document.getElementById('login-error');
  const button = document.getElementById('login-submit');
  if (!username || !password) {
    if (errorBox) { errorBox.textContent = '请输入用户名和密码。'; errorBox.hidden = false; }
    return;
  }
  if (errorBox) errorBox.hidden = true;
  if (button) { button.disabled = true; button.textContent = '验证中…'; }
  try {
    const data = await api('api/auth/login', { method: 'POST', body: { username, password } });
    hydrateSession(data);
    renderShell();
    showToast('登录成功', 'success');
    if (!window.location.hash) {
      window.location.hash = '#/overview';
    } else {
      handleRoute();
    }
  } catch (error) {
    if (errorBox) {
      errorBox.textContent = error.message || '登录失败';
      errorBox.hidden = false;
    }
    if (button) { button.disabled = false; button.textContent = '登录'; }
  }
}

function renderShell() {
  document.title = 'SSRF Signal';
  const initials = String((state.user && state.user.username) || 'A').slice(0, 2).toUpperCase();
  const navHtml = NAV.map((item) => `
    <a class="nav-item" data-route="${item.route}" href="#/${item.route}">
      <span class="nav-icon">${icon(item.icon, 16)}</span>
      <span class="nav-label">${esc(item.label)}</span>
    </a>
  `).join('');
  document.getElementById('app').innerHTML = `
    <div class="site-shell">
      <header class="global-header">
        <div class="global-header-inner">
          <a class="brand" href="#/overview" aria-label="SSRF Signal 首页">
            <span class="brand-svg-wrap">${BRAND_MARK}</span>
            <span class="brand-name">SSRF Signal</span>
          </a>
          <nav class="top-nav" aria-label="主导航">${navHtml}</nav>
          <div class="header-right">
            <div class="user-chip">
              <span class="avatar">${esc(initials)}</span>
              <span class="user-name">${esc(state.user ? state.user.username : 'admin')}</span>
            </div>
            <button class="icon-btn logout-btn" type="button" data-action="logout" aria-label="退出登录" title="退出登录">${icon('logout', 18)}</button>
          </div>
        </div>
      </header>
      <main id="main" class="main" tabindex="-1"></main>
    </div>
  `;
}

function setActiveNav(route) {
  document.querySelectorAll('.nav-item').forEach((element) => {
    element.classList.toggle('active', element.dataset.route === route);
  });
}

function routeFromHash() {
  const raw = String(window.location.hash || '').replace(/^#\/?/, '').split('?')[0];
  return NAV.some((item) => item.route === raw) ? raw : 'overview';
}

function handleRoute() {
  if (!state.user) return;
  const route = routeFromHash();
  state.route = route;
  document.title = `${ROUTE_TITLES[route] || '概览'} · SSRF Signal`;
  setActiveNav(route);
  if (route !== 'logs') stopLogTimer();
  if (route !== 'requests') stopRequestsTimer();
  closeOverlay();
  const main = document.getElementById('main');
  if (main) main.scrollTop = 0;
  switch (route) {
    case 'requests': renderRequestsPage(); break;
    case 'tokens': renderTokensPage(); break;
    case 'admins': renderAdminsPage(); break;
    case 'logs': renderLogsPage(); break;
    case 'system': renderSystemPage(); break;
    default: renderOverview(); break;
  }
}

async function doLogout() {
  stopLogTimer();
  stopRequestsTimer();
  try {
    await api('api/auth/logout', { method: 'POST' });
  } catch (_error) {
    // The local session is still cleared below; a 401 just means it was gone.
  }
  state.user = null;
  state.csrf = '';
  state.list = null;
  state.tokens = null;
  state.admins = [];
  state.stats = null;
  state.detailId = null;
  closeOverlay();
  if (window.history && window.history.replaceState) {
    window.history.replaceState(null, '', window.location.pathname);
  }
  renderLogin();
  showToast('已退出登录', 'info');
}

function bindGlobalEvents() {
  document.addEventListener('click', handleGlobalClick);
  document.addEventListener('submit', handleGlobalSubmit);
  document.addEventListener('keydown', handleGlobalKeydown);
}

function handleGlobalKeydown(event) {
  if (event.key === 'Escape' && overlayElement) {
    closeOverlay();
    return;
  }
  if ((event.key === 'Enter' || event.key === ' ') && event.target && event.target.matches && event.target.matches('tr.request-row[data-action]')) {
    event.preventDefault();
    event.target.click();
  }
}

function handleGlobalClick(event) {
  const target = event.target.closest ? event.target.closest('[data-action]') : null;
  if (!target) return;
  const action = target.dataset.action;
  const id = target.dataset.id ? Number(target.dataset.id) : null;
  switch (action) {
    case 'logout': doLogout(); break;
    case 'close-overlay': closeOverlay(); break;
    case 'open-request': if (id !== null) openRequestDetail(id); break;
    case 'filter-tag': filterByTag(target.dataset.tag || ''); break;
    case 'refresh-overview': renderOverview(); break;
    case 'load-system': renderSystemPage(); break;
    case 'refresh-requests': state.listSignature = null; loadRequests(); break;
    case 'refresh-tokens': loadTokens(); break;
    case 'refresh-admins': loadAdmins(); break;
    case 'refresh-logs': loadLogs(true); break;
    case 'refresh-audit': loadAudit(true); break;
    case 'logs-load-more': loadLogs(false); break;
    case 'audit-load-more': loadAudit(false); break;
    case 'new-token': openTokenCreate(); break;
    case 'new-admin': openAdminCreate(); break;
    case 'reset-admin-password':
      if (id !== null) openAdminPassword(id, target.dataset.name || '');
      break;
    case 'toggle-admin':
      if (id !== null) toggleAdmin(id, target.dataset.name || '', target.dataset.active === '1');
      break;
    case 'delete-admin':
      if (id !== null) deleteAdmin(id, target.dataset.name || '');
      break;
    case 'revoke-token': revokeToken(id, target.dataset.name || ''); break;
    case 'reset-filters': resetFilters(); break;
    case 'quick-range': setQuickRange(target.dataset.range || '24h'); break;
    case 'page-prev': changePage(-1); break;
    case 'page-next': changePage(1); break;
    case 'export-csv': downloadExport('csv'); break;
    case 'export-json': downloadExport('json'); break;
    case 'copy-probe': copyProbe(); break;
    case 'copy-token': copyToken(); break;
    case 'copy-raw': copyRaw(); break;
    case 'reveal-secret': revealSecret(target); break;
    case 'delete-request': requestDelete(target); break;
    case 'log-tab': switchLogTab(target.dataset.tab || 'app'); break;
    case 'reset-settings': resetSettings(); break;
    default: break;
  }
}

async function handleGlobalSubmit(event) {
  const form = event.target.closest ? event.target.closest('form[data-form]') : null;
  if (!form) return;
  event.preventDefault();
  const kind = form.dataset.form;
  if (kind === 'login') {
    await submitLogin(form);
  } else if (kind === 'filters') {
    applyFiltersFromForm(form);
  } else if (kind === 'triage') {
    await saveTriage(form);
  } else if (kind === 'token-create') {
    await createTokenFromForm(form);
  } else if (kind === 'admin-create') {
    await createAdminFromForm(form);
  } else if (kind === 'admin-password') {
    await updateAdminPasswordFromForm(form);
  } else if (kind === 'settings') {
    await saveSettings(form);
  }
}

/* ---------------------------------------------------------------------------
 * Overview page
 * ------------------------------------------------------------------------- */
function pageHead(kicker, title, lede, actions = '') {
  return `
    <section class="page-head">
      <div class="page-head-copy">
        <h1 class="display-title">${title}</h1>
        <p class="lede">${esc(lede)}</p>
      </div>
      ${actions ? `<div class="head-actions">${actions}</div>` : ''}
    </section>
  `;
}

function panelHead(title, subtitle = '', actions = '') {
  return `
    <div class="panel-head">
      <div>
        <h2 class="panel-title">${esc(title)}</h2>
        ${subtitle ? `<p class="panel-sub">${esc(subtitle)}</p>` : ''}
      </div>
      ${actions ? `<div class="panel-actions">${actions}</div>` : ''}
    </div>
  `;
}

function renderOverview() {
  const main = document.getElementById('main');
  if (!main) return;
  const seq = ++state.overviewSeq;
  main.innerHTML = `
    ${pageHead('', '概览', '查看捕获量、来源分布、最近回连与快速探测。')}
    <div class="skeleton-grid">
      <div class="skeleton skeleton-metric"></div>
      <div class="skeleton skeleton-metric"></div>
      <div class="skeleton skeleton-metric"></div>
      <div class="skeleton skeleton-metric"></div>
      <div class="skeleton skeleton-chart"></div>
      <div class="skeleton skeleton-side"></div>
    </div>
  `;
  Promise.all([
    api('api/v1/stats'),
    api('api/v1/requests?limit=7&sort=newest'),
  ]).then(([stats, recent]) => {
    if (seq !== state.overviewSeq || state.route !== 'overview' || !state.user) return;
    state.stats = stats;
    renderOverviewContent(stats, recent);
  }).catch((error) => {
    if (seq !== state.overviewSeq || state.route !== 'overview') return;
    if (!state.user) return;
    main.innerHTML = `${pageHead('', '概览', '查看捕获量、来源分布、最近回连与快速探测。')}
      <div class="empty-state">
        <span class="empty-icon">${icon('alert', 28)}</span>
        <h3>无法读取概览</h3>
        <p>${esc(error.message || '服务暂时不可用')}</p>
        <button class="btn btn-primary" type="button" data-action="refresh-overview">${icon('refresh')} 重试</button>
      </div>`;
  });
}

function renderOverviewContent(stats, recent) {
  const main = document.getElementById('main');
  const series = stats.series || [];
  const topTags = stats.top_tags || [];
  const topUas = stats.top_uas || [];
  const topPaths = stats.top_paths || [];
  const statusCounts = stats.status_counts || {};
  const maxStatus = Object.values(statusCounts).reduce((sum, value) => sum + Number(value || 0), 0);
  const statusRows = Object.keys(STATUS_META).map((key) => {
    const count = Number(statusCounts[key] || 0);
    const percent = maxStatus ? Math.round((count / maxStatus) * 100) : 0;
    return `<div class="status-line">
      <span class="status-line-label">${statusBadge(key)}</span>
      <svg class="status-bar" viewBox="0 0 120 6" preserveAspectRatio="none" aria-hidden="true">
        <rect class="status-bar-bg" x="0" y="0" width="120" height="6"/>
        <rect class="status-bar-fill status-fill-${key}" x="0" y="0" width="${Math.max(percent ? 2 : 0, percent * 1.2).toFixed(1)}" height="6"/>
      </svg>
      <span class="status-line-count">${fmtNumber(count)}</span>
    </div>`;
  }).join('');
  const tagItems = topTags.length ? topTags.map((item) => `
    <button class="rank-item" type="button" data-action="filter-tag" data-tag="${attr(item.value)}">
      <span class="rank-label">${esc(item.value)}</span>
      <span class="rank-count">${fmtNumber(item.count)}</span>
    </button>
  `).join('') : '<p class="muted empty-small">暂无标签。</p>';
  const uaItems = topUas.map((item) => `
    <div class="rank-item rank-static" title="${attr(item.value)}">
      <span class="rank-label">${esc(shorten(item.value, 46))}</span>
      <span class="rank-count">${fmtNumber(item.count)}</span>
    </div>
  `).join('') || '<p class="muted empty-small">暂无 User-Agent。</p>';
  const pathItems = topPaths.map((item) => `
    <div class="rank-item rank-static" title="${attr(item.value)}">
      <span class="rank-label mono">${esc(shorten(item.value, 44))}</span>
      <span class="rank-count">${fmtNumber(item.count)}</span>
    </div>
  `).join('') || '<p class="muted empty-small">暂无路径。</p>';
  main.innerHTML = `
    ${pageHead('', '概览', '查看捕获量、来源分布、最近回连与快速探测。', `
      <button class="btn btn-ghost" type="button" data-action="refresh-overview">${icon('refresh')} 刷新</button>
    `)}
    <div class="metric-grid">
      <article class="metric-card">
        <div class="metric-top"><span class="metric-label">总请求数</span><span class="metric-icon">${icon('requests', 18)}</span></div>
        <div class="metric-value">${fmtNumber(stats.total)}</div>
        <div class="metric-sub">保留期内的全部回连</div>
      </article>
      <article class="metric-card">
        <div class="metric-top"><span class="metric-label">独立客户端</span><span class="metric-icon">${icon('globe', 18)}</span></div>
        <div class="metric-value">${fmtNumber(stats.unique_ips)}</div>
        <div class="metric-sub">按有效客户端 IP 去重</div>
      </article>
      <article class="metric-card">
        <div class="metric-top"><span class="metric-label">User-Agent 种类</span><span class="metric-icon">${icon('layers', 18)}</span></div>
        <div class="metric-value">${fmtNumber(stats.unique_uas)}</div>
        <div class="metric-sub">探测工具与浏览器指纹</div>
      </article>
      <article class="metric-card metric-card-accent">
        <div class="metric-top"><span class="metric-label">带请求 Tag 的测试</span><span class="metric-icon">${icon('hash', 18)}</span></div>
        <div class="metric-value">${fmtNumber(stats.unique_tags)}</div>
        <div class="metric-sub">通过 tag 归组的测试</div>
      </article>
    </div>
    <div class="dashboard-grid">
      <section class="panel chart-panel">
        ${panelHead('请求趋势', '按时间桶统计的回连数量', `<span class="tiny-label">时间粒度 ${esc(fmtDuration(stats.bucket_ms))}</span>`)}
        <div class="chart-wrap">
          ${renderVolumeChart(series, stats.bucket_ms)}
          <div class="chart-foot">
            <span>${series.length ? fmtShort(series[0].ts) : '—'}</span>
            <span class="chart-foot-center">${series.length ? `${fmtNumber(series.reduce((sum, item) => sum + Number(item.count || 0), 0))} 条` : '暂无数据'}</span>
            <span>${series.length ? fmtShort(series[series.length - 1].ts) : '—'}</span>
          </div>
        </div>
      </section>
      <section class="panel probe-panel">
        ${panelHead('快速探测', '生成带 tag 的回连地址')}
        <div class="probe-form">
          <div class="probe-row">
            <div class="field">
              <label for="probe-tag">请求 Tag</label>
              <input id="probe-tag" class="input" placeholder="test-001" maxlength="64" autocomplete="off">
            </div>
            <div class="field field-narrow">
              <label for="probe-mode">载体</label>
              <select id="probe-mode" class="select">
                <option value="path">路径</option>
                <option value="query">Query</option>
              </select>
            </div>
          </div>
          <div class="field">
            <label for="probe-path">探测路径</label>
            <input id="probe-path" class="input mono" placeholder="/" value="/" autocomplete="off">
          </div>
          <div class="probe-output">
            <div class="probe-output-label">回调地址</div>
            <code id="probe-url">等待 tag…</code>
          </div>
          <div class="probe-actions">
            <button class="btn btn-primary" type="button" data-action="copy-probe">${icon('copy')} 复制地址</button>
            <span class="probe-hint">响应固定返回 <code>response-marker</code> 与 <code>message</code></span>
          </div>
        </div>
      </section>
    </div>
    <div class="dashboard-grid dashboard-grid-lower">
      <section class="panel recent-panel">
        ${panelHead('最近捕获', '最新的回连记录', `<a class="text-link" href="#/requests">查看全部 ${icon('arrowUpRight', 14)}</a>`)}
        ${renderRecentTable(recent.items || [])}
      </section>
      <section class="panel">
        ${panelHead('热门请求 Tag', '点击标签即可检索')}
        <div class="rank-list">${tagItems}</div>
      </section>
    </div>
    <div class="dashboard-grid dashboard-grid-three">
      <section class="panel">
        ${panelHead('研判状态', '各状态的请求数量')}
        <div class="status-list">${statusRows}</div>
      </section>
      <section class="panel">
        ${panelHead('User-Agent 排行', '按 UA 归并')}
        <div class="rank-list">${uaItems}</div>
      </section>
      <section class="panel">
        ${panelHead('路径排行', '按请求路径归并')}
        <div class="rank-list">${pathItems}</div>
      </section>
    </div>
  `;
  bindProbeInputs();
}

function renderRecentTable(items) {
  if (!items.length) {
    return `<div class="empty-state empty-compact">
      <span class="empty-icon">${icon('terminal', 24)}</span>
      <h3>还没有捕获</h3>
      <p>把上面的探测地址放进 SSRF 场景，第一条回连就会出现在这里。</p>
    </div>`;
  }
  return `<div class="table-wrap">
    <table class="data-table recent-table">
      <thead><tr><th>时间</th><th>方法</th><th>路径</th><th>来源 IP</th><th>研判</th></tr></thead>
      <tbody>
        ${items.map((item) => `
          <tr class="request-row" data-action="open-request" data-id="${item.id}" tabindex="0">
            <td class="nowrap muted">${esc(fmtShort(item.created_at))}</td>
            <td>${methodBadge(item.method)}</td>
            <td class="path-cell"><span class="mono" title="${attr(item.path)}">${esc(shorten(item.path, 42))}</span></td>
            <td class="mono nowrap">${esc(item.client_ip || item.remote_ip || '—')}</td>
            <td>${statusBadge(item.status)}</td>
          </tr>
        `).join('')}
      </tbody>
    </table>
  </div>`;
}

function renderVolumeChart(series, bucketMs) {
  const width = 760;
  const height = 230;
  const left = 12;
  const right = 12;
  const top = 18;
  const bottom = 8;
  const plotHeight = height - top - bottom;
  const counts = series.map((item) => Number(item.count || 0));
  const max = Math.max(1, ...counts);
  const step = (width - left - right) / Math.max(1, series.length);
  const gap = Math.min(5, step * 0.26);
  const bars = series.map((item, index) => {
    const count = Number(item.count || 0);
    const barHeight = count ? (count / max) * plotHeight : 0;
    const x = left + index * step + gap / 2;
    const y = top + (plotHeight - barHeight);
    const w = Math.max(2, step - gap);
    const label = `${fmtShort(item.ts)} · ${count} signals`;
    return `<rect class="chart-bar ${count ? '' : 'chart-bar-empty'}" x="${x.toFixed(2)}" y="${y.toFixed(2)}" width="${w.toFixed(2)}" height="${Math.max(count ? barHeight : 0, count ? 1 : 0).toFixed(2)}" rx="1"><title>${esc(label)}</title></rect>`;
  }).join('');
  const gridLines = [0.25, 0.5, 0.75].map((ratio) => {
    const y = top + plotHeight * (1 - ratio);
    return `<line class="chart-grid-line" x1="${left}" y1="${y.toFixed(2)}" x2="${width - right}" y2="${y.toFixed(2)}"/>`;
  }).join('');
  return `<svg class="chart-svg" viewBox="0 0 ${width} ${height}" preserveAspectRatio="none" role="img" aria-label="请求量随时间分布">
    ${gridLines}
    <line class="chart-grid-line chart-baseline" x1="${left}" y1="${top + plotHeight}" x2="${width - right}" y2="${top + plotHeight}"/>
    ${bars}
  </svg>`;
}

function bindProbeInputs() {
  const tagInput = document.getElementById('probe-tag');
  const modeInput = document.getElementById('probe-mode');
  const pathInput = document.getElementById('probe-path');
  if (!tagInput || !modeInput || !pathInput) return;
  const update = () => updateProbeUrl();
  [tagInput, modeInput, pathInput].forEach((element) => element.addEventListener('input', update));
  modeInput.addEventListener('change', update);
  update();
}

function probeUrl() {
  const tagInput = document.getElementById('probe-tag');
  const modeInput = document.getElementById('probe-mode');
  const pathInput = document.getElementById('probe-path');
  if (!tagInput || !modeInput || !pathInput) return { url: '', valid: false };
  const tag = tagInput.value.trim();
  if (!tag) return { url: '', valid: false, reason: '等待 tag…' };
  if (!/^[A-Za-z0-9_.:-]+$/.test(tag)) return { url: '', valid: false, reason: 'tag 仅支持字母、数字、._:-' };
  const rawPath = pathInput.value.trim() || '/';
  const origin = window.location.origin;
  const mode = modeInput.value;
  if (mode === 'path') {
    const extra = '/' + rawPath.replace(/^\/+/, '');
    return { url: `${origin}/t/${encodeURIComponent(tag)}${extra}`, valid: true };
  }
  const base = rawPath.startsWith('/') ? rawPath : '/' + rawPath;
  return { url: `${origin}${base}?tag=${encodeURIComponent(tag)}`, valid: true };
}

function updateProbeUrl() {
  const output = document.getElementById('probe-url');
  if (!output) return;
  const result = probeUrl();
  if (result.valid) {
    output.textContent = result.url;
    output.classList.remove('probe-url-invalid');
  } else {
    output.textContent = result.reason || '等待 tag…';
    output.classList.add('probe-url-invalid');
  }
}

async function copyProbe() {
  const result = probeUrl();
  if (!result.valid) {
    showToast(result.reason || '请先填写有效的 tag', 'error');
    return;
  }
  const ok = await copyText(result.url);
  showToast(ok ? '探测地址已复制' : '复制失败，请手动复制', ok ? 'success' : 'error');
}

/* ---------------------------------------------------------------------------
 * Request filters and list
 * ------------------------------------------------------------------------- */
function filterByTag(tag) {
  state.filters = Object.assign(defaultFilters(), { tag });
  state.offset = 0;
  if (state.route === 'requests') {
    renderRequestsPage();
  } else {
    window.location.hash = '#/requests';
  }
}

function setQuickRange(range) {
  const now = Date.now();
  const ranges = {
    '1h': 3600 * 1000,
    '24h': 24 * 3600 * 1000,
    '7d': 7 * 24 * 3600 * 1000,
  };
  if (range === 'all') {
    state.filters.fromMs = null;
    state.filters.toMs = null;
  } else if (ranges[range]) {
    state.filters.fromMs = now - ranges[range];
    state.filters.toMs = now;
  }
  syncFilterForm();
  state.offset = 0;
  state.listSignature = null;
  loadRequests();
}

function resetFilters() {
  state.filters = defaultFilters();
  state.offset = 0;
  syncFilterForm();
  loadRequests();
}

function syncFilterForm() {
  const form = document.getElementById('filter-form');
  if (!form) return;
  const values = state.filters;
  const set = (name, value) => {
    const field = form.elements[name];
    if (field) field.value = value === null || value === undefined ? '' : value;
  };
  set('from', toLocalInput(values.fromMs));
  set('to', toLocalInput(values.toMs));
  set('tag', values.tag);
  set('ua', values.ua);
  set('ip', values.ip);
  set('ip_scope', values.ipScope || 'client');
  set('method', values.method);
  set('status', values.status);
  set('transport', values.transport);
  set('path', values.path);
  set('q', values.q);
  set('sort', values.sort || 'newest');
}

function readFilterForm(form) {
  const get = (name) => {
    const field = form.elements[name];
    return field ? String(field.value || '').trim() : '';
  };
  const fromValue = form.elements.from ? String(form.elements.from.value || '') : '';
  const toValue = form.elements.to ? String(form.elements.to.value || '') : '';
  return {
    fromMs: fromLocalInput(fromValue),
    toMs: fromLocalInput(toValue),
    tag: get('tag'),
    ua: get('ua'),
    ip: get('ip'),
    ipScope: get('ip_scope') || 'client',
    method: get('method').toUpperCase(),
    status: get('status'),
    transport: get('transport'),
    path: get('path'),
    q: get('q'),
    sort: get('sort') || 'newest',
  };
}

function applyFiltersFromForm(form) {
  const filters = readFilterForm(form);
  if (filters.fromMs !== null && filters.toMs !== null && filters.fromMs > filters.toMs) {
    showToast('开始时间不能晚于结束时间', 'error');
    return;
  }
  if (filters.ip && !/^[0-9a-fA-F:.]+(?:\/\d{1,3})?$/.test(filters.ip)) {
    showToast('请输入有效的 IP 或 CIDR', 'error');
    return;
  }
  state.filters = filters;
  state.offset = 0;
  state.listSignature = null;
  loadRequests();
}

function renderRequestsPage() {
  const main = document.getElementById('main');
  if (!main) return;
  state.offset = 0;
  const filters = state.filters;
  const tagOptions = state.suggestions ? state.suggestions.tags : [];
  const uaOptions = state.suggestions ? state.suggestions.uas : [];
  main.innerHTML = `
    ${pageHead('', '捕获记录', '按 tag、User-Agent、时间、IP、路径与关键词检索回连。', `
      <button class="btn btn-ghost" type="button" data-action="refresh-requests">${icon('refresh')} 刷新</button>
      <button class="btn btn-ghost" type="button" data-action="export-csv">${icon('download')} CSV</button>
      <button class="btn btn-primary" type="button" data-action="export-json">${icon('download')} JSON</button>
    `)}
    <section class="panel filter-panel">
      <form id="filter-form" data-form="filters" autocomplete="off">
        <div class="filter-head">
          <div class="filter-title"><span class="kicker">筛选</span><span>检索条件</span></div>
          <div class="quick-ranges">
            <button class="quick-btn" type="button" data-action="quick-range" data-range="1h">1 小时</button>
            <button class="quick-btn" type="button" data-action="quick-range" data-range="24h">24 小时</button>
            <button class="quick-btn" type="button" data-action="quick-range" data-range="7d">7 天</button>
            <button class="quick-btn" type="button" data-action="quick-range" data-range="all">全部</button>
          </div>
        </div>
        <div class="filter-grid">
          <div class="field field-wide">
            <label for="filter-from">时间范围</label>
            <div class="range-inputs">
              <input id="filter-from" class="input" type="datetime-local" name="from" value="${attr(toLocalInput(filters.fromMs))}">
              <span class="range-sep">→</span>
              <input id="filter-to" class="input" type="datetime-local" name="to" value="${attr(toLocalInput(filters.toMs))}">
            </div>
          </div>
          <div class="field">
            <label for="filter-tag">请求 Tag</label>
            <input id="filter-tag" class="input" name="tag" list="tag-suggestions" placeholder="精确匹配" value="${attr(filters.tag)}">
            <datalist id="tag-suggestions">${tagOptions.map((tag) => `<option value="${attr(tag)}"></option>`).join('')}</datalist>
          </div>
          <div class="field">
            <label for="filter-ua">User-Agent</label>
            <input id="filter-ua" class="input" name="ua" list="ua-suggestions" placeholder="包含字符串" value="${attr(filters.ua)}">
            <datalist id="ua-suggestions">${uaOptions.map((ua) => `<option value="${attr(ua)}"></option>`).join('')}</datalist>
          </div>
          <div class="field">
            <label for="filter-ip">IP / CIDR</label>
            <div class="combined-input">
              <input id="filter-ip" class="input mono" name="ip" placeholder="203.0.113.5" value="${attr(filters.ip)}">
              <select id="filter-ip-scope" class="select mini-select" name="ip_scope">
                <option value="client" ${filters.ipScope === 'client' ? 'selected' : ''}>客户端</option>
                <option value="remote" ${filters.ipScope === 'remote' ? 'selected' : ''}>远端</option>
                <option value="any" ${filters.ipScope === 'any' ? 'selected' : ''}>任意</option>
              </select>
            </div>
          </div>
          <div class="field">
            <label for="filter-method">Method</label>
            <input id="filter-method" class="input" name="method" list="method-suggestions" placeholder="GET" value="${attr(filters.method)}">
            <datalist id="method-suggestions">
              ${['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD', 'TRACE', 'TCP'].map((method) => `<option value="${method}"></option>`).join('')}
            </datalist>
          </div>
          <div class="field">
            <label for="filter-status">研判状态</label>
            <select id="filter-status" class="select" name="status">
              <option value="">全部状态</option>
              ${Object.keys(STATUS_META).map((key) => `<option value="${key}" ${filters.status === key ? 'selected' : ''}>${esc(STATUS_META[key].label)}</option>`).join('')}
            </select>
          </div>
          <div class="field">
            <label for="filter-transport">传输协议</label>
            <select id="filter-transport" class="select" name="transport">
              <option value="">全部协议</option>
              <option value="http" ${filters.transport === 'http' ? 'selected' : ''}>HTTP</option>
              <option value="tcp" ${filters.transport === 'tcp' ? 'selected' : ''}>TCP</option>
            </select>
          </div>
          <div class="field">
            <label for="filter-status-sort">排序</label>
            <select id="filter-status-sort" class="select" name="sort">
              <option value="newest" ${filters.sort !== 'oldest' ? 'selected' : ''}>最新优先</option>
              <option value="oldest" ${filters.sort === 'oldest' ? 'selected' : ''}>最早优先</option>
            </select>
          </div>
          <div class="field field-wide">
            <label for="filter-path">路径包含</label>
            <input id="filter-path" class="input mono" name="path" placeholder="/api/ or /audit" value="${attr(filters.path)}">
          </div>
          <div class="field field-wide">
            <label for="filter-q">全文字段</label>
            <input id="filter-q" class="input" name="q" placeholder="路径、query、body、header、UA、tag 中搜索" value="${attr(filters.q)}">
          </div>
        </div>
        <div class="filter-actions">
          <button class="btn btn-primary" type="submit">${icon('search')} 应用筛选</button>
          <button class="btn btn-ghost" type="button" data-action="reset-filters">重置</button>
        </div>
      </form>
    </section>
    <section class="panel list-panel">
      <div class="panel-head">
        <div>
          <h2 class="panel-title">捕获结果</h2>
          <p class="panel-sub" id="list-summary">正在读取…</p>
        </div>
        <div class="panel-actions">
          <label class="check auto-refresh" for="requests-auto">
            <input type="checkbox" id="requests-auto" ${state.requestsAuto ? 'checked' : ''}>
            <span>自动刷新 <span class="muted">5s</span></span>
          </label>
          <span class="tiny-label" id="list-range"></span>
        </div>
      </div>
      <div id="list-region">${tableSkeleton()}</div>
      <div class="pagination" id="pagination"></div>
    </section>
  `;
  const autoRefresh = document.getElementById('requests-auto');
  if (autoRefresh) {
    autoRefresh.addEventListener('change', () => {
      state.requestsAuto = autoRefresh.checked;
      if (state.requestsAuto) startRequestsTimer();
      else stopRequestsTimer();
    });
  }
  loadSuggestions();
  loadRequests();
  startRequestsTimer();
}

async function loadSuggestions() {
  if (state.suggestions) return;
  try {
    const stats = await api('api/v1/stats');
    state.suggestions = {
      tags: (stats.top_tags || []).map((item) => item.value),
      uas: (stats.top_uas || []).map((item) => item.value),
    };
    const tagList = document.getElementById('tag-suggestions');
    const uaList = document.getElementById('ua-suggestions');
    if (tagList) tagList.innerHTML = state.suggestions.tags.map((tag) => `<option value="${attr(tag)}"></option>`).join('');
    if (uaList) uaList.innerHTML = state.suggestions.uas.map((ua) => `<option value="${attr(ua)}"></option>`).join('');
  } catch (_error) {
    // Suggestions are an enhancement and should not block the list.
  }
}

function tableSkeleton() {
  return `<div class="skeleton-table">
    <div class="skeleton skeleton-row"></div>
    <div class="skeleton skeleton-row"></div>
    <div class="skeleton skeleton-row"></div>
    <div class="skeleton skeleton-row"></div>
    <div class="skeleton skeleton-row"></div>
  </div>`;
}

function renderRequestTable(items) {
  if (!items.length) {
    return `<div class="empty-state">
      <span class="empty-icon">${icon('search', 28)}</span>
      <h3>没有匹配的请求</h3>
      <p>调整 tag、UA、IP、时间范围或关键词后再试。也可以直接生成一个带 tag 的探测地址。</p>
    </div>`;
  }
  return `<div class="table-wrap">
    <table class="data-table request-table">
      <thead>
        <tr>
          <th>时间</th>
          <th>方法</th>
          <th>路径 / Query</th>
          <th>请求 Tag</th>
          <th>客户端 IP</th>
          <th>User-Agent</th>
          <th>研判</th>
          <th class="th-right">#</th>
        </tr>
      </thead>
      <tbody>
        ${items.map((item) => {
          const isTcp = item.transport === 'tcp';
          const query = item.query_string ? '?' + item.query_string : '';
          const target = (item.path || (isTcp ? '(tcp stream)' : '/')) + query;
          const remoteDiffers = item.remote_ip && item.client_ip && item.remote_ip !== item.client_ip;
          return `<tr class="request-row" data-action="open-request" data-id="${item.id}" tabindex="0">
            <td class="nowrap">
              <div class="cell-primary">${esc(fmtShort(item.created_at))}</div>
              <div class="cell-sub">${esc(fmtRelative(item.created_at))}</div>
            </td>
            <td>${methodBadge(item.method)}</td>
            <td class="path-cell">
              <div class="cell-primary mono path-ellipsis" title="${attr(target)}">${esc(target)}</div>
              <div class="cell-sub">${esc(isTcp ? 'TCP stream' : (item.host || '—'))}</div>
            </td>
            <td>${item.tag ? `<span class="chip chip-tag">${esc(item.tag)}</span>` : '<span class="muted">—</span>'}</td>
            <td class="nowrap">
              <div class="cell-primary mono">${esc(item.client_ip || '—')}</div>
              ${remoteDiffers ? `<div class="cell-sub">remote ${esc(item.remote_ip)}</div>` : ''}
            </td>
            <td class="ua-cell"><span title="${attr(item.user_agent || '')}">${esc(shorten(item.user_agent || '—', 36))}</span></td>
            <td>${statusBadge(item.status)}</td>
            <td class="th-right mono muted">#${item.id}</td>
          </tr>`;
        }).join('')}
      </tbody>
    </table>
  </div>`;
}

function renderPagination(data) {
  const container = document.getElementById('pagination');
  if (!container) return;
  const hasPrev = data.offset > 0;
  const hasNext = data.offset + data.limit < data.total;
  const page = Math.floor(data.offset / data.limit) + 1;
  const totalPages = Math.max(1, Math.ceil(data.total / data.limit));
  container.innerHTML = `
    <button class="btn btn-ghost btn-small" type="button" data-action="page-prev" ${hasPrev ? '' : 'disabled'}>${icon('chevronLeft', 15)} 上一页</button>
    <span class="pagination-info">第 <strong>${page}</strong> / ${totalPages} 页</span>
    <button class="btn btn-ghost btn-small" type="button" data-action="page-next" ${hasNext ? '' : 'disabled'}>下一页 ${icon('chevronRight', 15)}</button>
  `;
}

function renderListMeta(data) {
  const summary = document.getElementById('list-summary');
  if (!summary) return;
  const start = data.total ? data.offset + 1 : 0;
  const end = Math.min(data.offset + data.items.length, data.total);
  summary.textContent = data.total
    ? `显示第 ${start}–${end} 条，共 ${fmtNumber(data.total)} 条捕获记录`
    : '共 0 条捕获记录';
  const range = document.getElementById('list-range');
  if (range) range.textContent = data.sort === 'oldest' ? '最早优先' : '最新优先';
}

async function loadRequests(options = {}) {
  const silent = Boolean(options.silent);
  const region = document.getElementById('list-region');
  if (!region) return;
  const seq = ++state.listSeq;
  state.listLoading = true;
  if (!silent) region.innerHTML = tableSkeleton();
  try {
    const params = buildRequestQuery(true);
    const data = await api('api/v1/requests?' + params.toString());
    if (seq !== state.listSeq || state.route !== 'requests' || !state.user) return;
    const signature = JSON.stringify(data);
    state.listLoading = false;
    if (silent && signature === state.listSignature) return;
    state.list = data;
    state.listSignature = signature;
    region.innerHTML = renderRequestTable(data.items || []);
    renderListMeta(data);
    renderPagination(data);
  } catch (error) {
    if (seq !== state.listSeq || state.route !== 'requests' || !state.user) return;
    state.listLoading = false;
    // Background refresh should not replace a usable table with an error state.
    if (silent && state.list) return;
    region.innerHTML = `<div class="empty-state">
      <span class="empty-icon">${icon('alert', 28)}</span>
      <h3>读取记录失败</h3>
      <p>${esc(error.message || '请稍后重试')}</p>
      <button class="btn btn-primary" type="button" data-action="refresh-requests">${icon('refresh')} 重试</button>
    </div>`;
    showToast(error.message || '读取记录失败', 'error');
  }
}

function changePage(delta) {
  if (!state.list) return;
  const nextOffset = state.offset + delta * state.limit;
  if (nextOffset < 0) return;
  if (nextOffset >= state.list.total && delta > 0) return;
  state.offset = nextOffset;
  state.listSignature = null;
  loadRequests();
}

function downloadExport(format) {
  const params = buildRequestQuery(false);
  params.set('format', format);
  const url = './api/v1/requests/export?' + params.toString();
  showToast(`正在导出 ${format.toUpperCase()}…`, 'info');
  window.location.href = url;
}

/* ---------------------------------------------------------------------------
 * Request drawer
 * ------------------------------------------------------------------------- */
function requestTarget(request) {
  const base = request.path || (request.transport === 'tcp' ? '(tcp stream)' : '/');
  return base + (request.query_string ? '?' + request.query_string : '');
}

function renderRequestDrawer(request) {
  const isTcp = request.transport === 'tcp';
  const headers = Array.isArray(request.headers) ? request.headers : [];
  const queryParams = Array.isArray(request.query_params) ? request.query_params : [];
  const headerRows = headers.map((pair) => {
    const name = pair[0];
    const value = pair[1];
    const sensitive = SENSITIVE_HEADERS.has(String(name).toLowerCase());
    if (sensitive) {
      return `<tr>
        <td class="header-name">${esc(name)}</td>
        <td class="header-value">
          <span class="secret-value" data-secret-value="${attr(value)}">••••••••••••</span>
          <button class="btn-link" type="button" data-action="reveal-secret">${icon('eye', 14)} 显示</button>
        </td>
      </tr>`;
    }
    return `<tr><td class="header-name">${esc(name)}</td><td class="header-value"><span class="break">${esc(value)}</span></td></tr>`;
  }).join('');
  const queryRows = queryParams.length
    ? queryParams.map((pair) => `<tr><td class="header-name">${esc(pair[0])}</td><td class="header-value"><span class="break">${esc(pair[1])}</span></td></tr>`).join('')
    : '<tr><td colspan="2" class="muted">没有 query 参数。</td></tr>';
  const statusOptions = Object.keys(STATUS_META).map((key) => `<option value="${key}" ${request.status === key ? 'selected' : ''}>${esc(STATUS_META[key].label)}</option>`).join('');
  const raw = buildRawRequest(request);
  return `
    <div class="drawer-head">
      <div>
        <p class="kicker">请求 #${request.id}</p>
        <h2 class="drawer-title">${methodBadge(request.method)} <span class="mono">${esc(shorten(requestTarget(request), 74))}</span></h2>
      </div>
      <button class="icon-btn" type="button" data-action="close-overlay" aria-label="关闭抽屉">${icon('x')}</button>
    </div>
    <div class="drawer-body">
      <section class="detail-section triage-section">
        <form data-form="triage" data-id="${request.id}" class="triage-form">
          <div class="triage-top">
            <div class="field">
              <label for="triage-status">研判状态</label>
              <select id="triage-status" class="select" name="status">${statusOptions}</select>
            </div>
            <div class="field">
              <label for="triage-tag">请求 Tag</label>
              <input id="triage-tag" class="input mono" name="tag" maxlength="64" placeholder="test-001" value="${attr(request.tag || '')}">
            </div>
          </div>
          <div class="field">
            <label for="triage-note">研判备注</label>
            <textarea id="triage-note" class="textarea" name="note" rows="3" maxlength="5000" placeholder="补充验证结论、复现条件或误报原因…">${esc(request.note || '')}</textarea>
          </div>
          <div class="triage-actions">
            <span class="muted small">${request.triage_updated_at ? `上次更新：${esc(fmtTime(request.triage_updated_at, true))} · ${esc(request.triage_updated_by || '—')}` : '尚未人工研判'}</span>
            <button class="btn btn-primary btn-small" type="submit">${icon('check', 15)} 保存研判</button>
          </div>
        </form>
      </section>
      <section class="meta-grid">
        <div class="meta-item"><span class="meta-label">捕获时间</span><span class="meta-value mono">${esc(fmtTime(request.created_at, true))}</span></div>
        <div class="meta-item"><span class="meta-label">客户端 IP</span><span class="meta-value mono">${esc(request.client_ip || '—')}</span></div>
        <div class="meta-item"><span class="meta-label">远端 IP</span><span class="meta-value mono">${esc(request.remote_ip || '—')}</span></div>
        <div class="meta-item"><span class="meta-label">X-Forwarded-For</span><span class="meta-value mono">${esc(request.forwarded_for || '—')}</span></div>
        <div class="meta-item"><span class="meta-label">HOST</span><span class="meta-value mono">${esc(request.host || '—')}</span></div>
        <div class="meta-item"><span class="meta-label">源端口 / 目标端口</span><span class="meta-value mono">${esc(request.source_port ?? '—')} → ${esc(request.target_port ?? '—')}</span></div>
        <div class="meta-item meta-wide"><span class="meta-label">User-Agent</span><span class="meta-value break">${esc(request.user_agent || '—')}</span></div>
        <div class="meta-item"><span class="meta-label">传输协议</span><span class="meta-value mono">${esc(request.transport || 'http')}</span></div>
        <div class="meta-item"><span class="meta-label">协议</span><span class="meta-value mono">${esc(request.protocol || '—')}</span></div>
        <div class="meta-item"><span class="meta-label">${isTcp ? '负载' : '请求体'}</span><span class="meta-value mono">${esc(fmtBytes(request.body_length || 0))}${request.body_encoding === 'base64' ? ' · base64' : ''}${request.body_truncated ? ' · truncated' : ''}</span></div>
      </section>
      ${isTcp ? '' : `<section class="detail-section">
        <div class="section-heading"><span class="kicker">请求头</span><span class="muted small">${headers.length} 个请求头${request.headers_truncated ? ' · 已截断' : ''}</span></div>
        <div class="fragment-table"><table class="data-table compact-table"><thead><tr><th>Name</th><th>Value</th></tr></thead><tbody>${headerRows || '<tr><td colspan="2" class="muted">没有请求头。</td></tr>'}</tbody></table></div>
      </section>
      <section class="detail-section">
        <div class="section-heading"><span class="kicker">Query 参数</span><span class="muted small">${queryParams.length} 个参数</span></div>
        <div class="fragment-table"><table class="data-table compact-table"><thead><tr><th>Key</th><th>Value</th></tr></thead><tbody>${queryRows}</tbody></table></div>
      </section>`}
      <section class="detail-section">
        <div class="section-heading"><span class="kicker">${isTcp ? '负载' : '请求体'}</span><span class="muted small">${request.body_encoding === 'base64' ? '二进制 / Base64' : 'UTF-8 text'}</span></div>
        ${renderBodyBlock(request)}
      </section>
      <section class="detail-section">
        <div class="section-heading"><span class="kicker">${isTcp ? '原始数据' : '原始请求'}</span><span class="muted small">${isTcp ? '原始 TCP 数据' : '可复制到复现工具'}</span></div>
        <pre class="code-block raw-request" id="raw-request">${esc(raw)}</pre>
        <div class="detail-actions">
          <button class="btn btn-ghost btn-small" type="button" data-action="copy-raw">${icon('copy', 15)} ${isTcp ? '复制原始数据' : '复制原始请求'}</button>
          <button class="btn btn-danger btn-small" type="button" data-action="delete-request" data-id="${request.id}">${icon('trash', 15)} 删除记录</button>
        </div>
      </section>
    </div>
  `;
}

function renderBodyBlock(request) {
  if (!request.body) return '<p class="muted">没有请求体。</p>';
  if (request.body_encoding === 'base64') {
    return `<div class="note note-warn">请求体包含二进制内容，以 Base64 保存。</div><pre class="code-block">${esc(request.body)}</pre>`;
  }
  let pretty = request.body;
  const contentTypeHeader = (request.headers || []).find((pair) => String(pair[0]).toLowerCase() === 'content-type');
  const contentType = contentTypeHeader ? String(contentTypeHeader[1]).toLowerCase() : '';
  if (contentType.includes('json') || /^[\s]*[\[{]/.test(request.body)) {
    try {
      pretty = JSON.stringify(JSON.parse(request.body), null, 2);
    } catch (_error) {
      pretty = request.body;
    }
  }
  return `${request.body_truncated ? '<div class="note note-warn">请求体已按配置截断。</div>' : ''}<pre class="code-block">${esc(pretty)}</pre>`;
}

function buildRawRequest(request) {
  if (request.transport === 'tcp') {
    return request.body || '(empty TCP stream)';
  }
  let raw = `${request.method || 'GET'} ${requestTarget(request)} ${request.protocol || 'HTTP/1.1'}`;
  (request.headers || []).forEach((pair) => {
    raw += `\n${pair[0]}: ${pair[1]}`;
  });
  raw += '\n\n' + (request.body || '');
  return raw;
}

async function openRequestDetail(id) {
  state.detailId = id;
  const seq = ++state.detailSeq;
  openOverlay('drawer', `
    <div class="drawer-head">
      <div>
        <p class="kicker">请求 #${esc(id)}</p>
        <h2 class="drawer-title">读取捕获记录…</h2>
      </div>
      <button class="icon-btn" type="button" data-action="close-overlay" aria-label="关闭抽屉">${icon('x')}</button>
    </div>
    <div class="drawer-body"><div class="drawer-loading"><span class="spinner"></span><span>正在载入请求详情</span></div></div>
  `);
  try {
    const data = await api(`api/v1/requests/${id}`);
    if (seq !== state.detailSeq || !overlayElement || state.detailId !== id) return;
    setOverlayContent(renderRequestDrawer(data.request));
  } catch (error) {
    if (seq !== state.detailSeq || !overlayElement) return;
    setOverlayContent(`
      <div class="drawer-head">
        <div><p class="kicker">请求 #${esc(id)}</p><h2 class="drawer-title">无法读取</h2></div>
        <button class="icon-btn" type="button" data-action="close-overlay" aria-label="关闭">${icon('x')}</button>
      </div>
      <div class="drawer-body"><div class="empty-state"><span class="empty-icon">${icon('alert', 28)}</span><h3>读取失败</h3><p>${esc(error.message || '')}</p></div></div>
    `);
  }
}

async function saveTriage(form) {
  const id = Number(form.dataset.id);
  const formData = new FormData(form);
  const button = form.querySelector('button[type="submit"]');
  if (button) button.disabled = true;
  try {
    const payload = {
      status: String(formData.get('status') || 'new'),
      note: String(formData.get('note') || ''),
      tag: String(formData.get('tag') || ''),
    };
    const data = await api(`api/v1/requests/${id}`, { method: 'PATCH', body: payload });
    if (overlayElement && state.detailId === id) {
      setOverlayContent(renderRequestDrawer(data.request));
    }
    showToast('研判已保存', 'success');
    if (state.route === 'requests') loadRequests();
  } catch (error) {
    showToast(error.message || '保存失败', 'error');
    if (button) button.disabled = false;
  }
}

function requestDelete(button) {
  const id = Number(button.dataset.id);
  if (!button.dataset.armed) {
    button.dataset.armed = '1';
    button.classList.add('is-armed');
    button.innerHTML = `${icon('alert', 15)} 再次点击确认删除`;
    window.setTimeout(() => {
      if (document.body.contains(button)) {
        button.dataset.armed = '';
        button.classList.remove('is-armed');
        button.innerHTML = `${icon('trash', 15)} 删除记录`;
      }
    }, 4500);
    return;
  }
  button.disabled = true;
  api(`api/v1/requests/${id}`, { method: 'DELETE' }).then(() => {
    closeOverlay();
    showToast('记录已删除', 'success');
    if (state.route === 'requests') loadRequests();
  }).catch((error) => {
    button.disabled = false;
    showToast(error.message || '删除失败', 'error');
  });
}

function revealSecret(button) {
  const wrapper = button.closest('td');
  if (!wrapper) return;
  const secret = wrapper.querySelector('.secret-value');
  if (!secret) return;
  secret.textContent = secret.dataset.secretValue || '';
  secret.classList.add('revealed');
  button.remove();
}

async function copyRaw() {
  const raw = document.getElementById('raw-request');
  if (!raw) return;
  const ok = await copyText(raw.textContent || '');
  showToast(ok ? '原始请求已复制' : '复制失败', ok ? 'success' : 'error');
}

async function copyText(text) {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch (_error) {
    // fall through to the legacy path
  }
  try {
    const textarea = document.createElement('textarea');
    textarea.value = text;
    textarea.setAttribute('readonly', '');
    textarea.className = 'clipboard-proxy';
    document.body.appendChild(textarea);
    textarea.select();
    const ok = document.execCommand('copy');
    textarea.remove();
    return ok;
  } catch (_error) {
    return false;
  }
}


/* ---------------------------------------------------------------------------
 * Access tokens
 * ------------------------------------------------------------------------- */
function tokenStatusBadge(status) {
  const map = {
    active: { label: '有效', cls: 'token-active' },
    revoked: { label: '已吊销', cls: 'token-revoked' },
    expired: { label: '已过期', cls: 'token-expired' },
  };
  const meta = map[status] || { label: String(status || '未知'), cls: 'token-expired' };
  return `<span class="badge ${meta.cls}"><span class="badge-dot"></span>${esc(meta.label)}</span>`;
}

function apiBaseUrl() {
  return new URL('./api/v1/requests', window.location.href).toString();
}

function renderTokensPage() {
  const main = document.getElementById('main');
  if (!main) return;
  main.innerHTML = `
    ${pageHead('', '访问令牌', '为脚本、报告和自动化流程签发独立的 API 访问令牌。', `
      <button class="btn btn-ghost" type="button" data-action="refresh-tokens">${icon('refresh')} 刷新</button>
      <button class="btn btn-primary" type="button" data-action="new-token">${icon('plus')} 新建令牌</button>
    `)}
    <section class="panel token-help">
      <div class="panel-body token-help-grid">
        <div>
          <p class="kicker">API 鉴权</p>
          <h2 class="panel-title">Bearer token</h2>
          <p class="panel-sub">在 API 请求头中携带令牌。后台会话与 API 令牌互相独立，令牌默认只读。</p>
        </div>
        <div class="help-code">
          <div class="code-label">请求头</div>
          <code class="inline-code">Authorization: Bearer ssrf_…</code>
          <div class="code-label">API 地址</div>
          <code class="inline-code">${esc(apiBaseUrl())}</code>
        </div>
      </div>
    </section>
    <section class="panel list-panel">
      <div class="panel-head">
        <div>
          <h2 class="panel-title">令牌列表</h2>
          <p class="panel-sub" id="token-summary">正在读取…</p>
        </div>
        <div class="panel-actions"><span class="tiny-label">HMAC / SHA-256 HASHED AT REST</span></div>
      </div>
      <div id="token-region">${tableSkeleton()}</div>
    </section>
  `;
  loadTokens();
}

async function loadTokens() {
  const region = document.getElementById('token-region');
  if (!region) return;
  const seq = ++state.tokensSeq;
  region.innerHTML = tableSkeleton();
  try {
    const data = await api('api/admin/tokens');
    if (seq !== state.tokensSeq || state.route !== 'tokens' || !state.user) return;
    state.tokens = data.items || [];
    region.innerHTML = renderTokenTable(state.tokens);
    const summary = document.getElementById('token-summary');
    if (summary) summary.textContent = `共 ${fmtNumber(state.tokens.length)} 个令牌`;
  } catch (error) {
    if (seq !== state.tokensSeq || state.route !== 'tokens' || !state.user) return;
    region.innerHTML = `<div class="empty-state">
      <span class="empty-icon">${icon('alert', 28)}</span>
      <h3>读取令牌失败</h3>
      <p>${esc(error.message || '请稍后重试')}</p>
      <button class="btn btn-primary" type="button" data-action="refresh-tokens">${icon('refresh')} 重试</button>
    </div>`;
    showToast(error.message || '读取令牌失败', 'error');
  }
}

function renderTokenTable(items) {
  if (!items.length) {
    return `<div class="empty-state">
      <span class="empty-icon">${icon('tokens', 28)}</span>
      <h3>还没有访问令牌</h3>
      <p>创建第一个令牌，交给自动化检索脚本或协作流程使用。</p>
      <button class="btn btn-primary" type="button" data-action="new-token">${icon('plus')} 新建令牌</button>
    </div>`;
  }
  return `<div class="table-wrap">
    <table class="data-table token-table">
      <thead><tr><th>名称</th><th>前缀</th><th>权限</th><th>请求 Tag 范围</th><th>状态</th><th>有效期</th><th>最近使用</th><th class="th-right">操作</th></tr></thead>
      <tbody>
        ${items.map((token) => {
          const scopes = (token.scopes || []).map(scopeBadge).join('');
          const expires = token.expires_at ? fmtTime(token.expires_at, true) : '永不过期';
          const lastUsed = token.last_used_at ? fmtTime(token.last_used_at, true) : '未使用';
          return `<tr>
            <td>
              <div class="cell-primary">${esc(token.name)}</div>
              <div class="cell-sub">创建时 ${esc(fmtTime(token.created_at, true))}</div>
            </td>
            <td><code class="token-prefix">${esc(token.token_prefix)}…</code></td>
            <td><div class="scope-list">${scopes}</div></td>
            <td>${token.tag_scope ? `<span class="chip chip-tag">${esc(token.tag_scope)}</span>` : '<span class="muted">不限</span>'}</td>
            <td>${tokenStatusBadge(token.status)}</td>
            <td class="nowrap">${esc(expires)}</td>
            <td>
              <div class="cell-primary nowrap">${esc(lastUsed)}</div>
              ${token.last_used_ip ? `<div class="cell-sub mono">${esc(token.last_used_ip)}</div>` : ''}
            </td>
            <td class="th-right">
              ${token.status === 'active' ? `<button class="btn btn-ghost btn-small btn-danger-ghost" type="button" data-action="revoke-token" data-id="${token.id}" data-name="${attr(token.name)}">吊销</button>` : '<span class="muted small">—</span>'}
            </td>
          </tr>`;
        }).join('')}
      </tbody>
    </table>
  </div>`;
}

function openTokenCreate() {
  openOverlay('modal', `
    <div class="modal-head">
      <div>
        <p class="kicker">创建令牌</p>
        <h2 class="modal-title">创建访问令牌</h2>
      </div>
      <button class="icon-btn" type="button" data-action="close-overlay" aria-label="关闭">${icon('x')}</button>
    </div>
    <form data-form="token-create" autocomplete="off">
      <div class="modal-body">
        <div class="field">
          <label for="token-name">名称</label>
          <input id="token-name" class="input" name="name" maxlength="80" placeholder="例如：nightly-report / red-team-02" required autofocus>
        </div>
        <div class="form-row">
          <div class="field">
            <label for="token-scopes">权限</label>
            <select id="token-scopes" class="select" name="scopes">
              <option value="read">只读 · 检索与导出</option>
              <option value="read,triage">只读 + 处置 · 可更新状态与备注</option>
            </select>
          </div>
          <div class="field">
            <label for="token-expiry">有效期</label>
            <select id="token-expiry" class="select" name="expires">
              <option value="7">7 天</option>
              <option value="30" selected>30 天</option>
              <option value="90">90 天</option>
              <option value="never">永不过期</option>
            </select>
          </div>
        </div>
        <div class="field">
          <label for="token-tag">请求 Tag 范围（可选）</label>
          <input id="token-tag" class="input mono" name="tag_scope" maxlength="64" placeholder="仅允许查询该 tag 的请求">
          <p class="field-help">绑定后，该令牌只能看到 tag 完全匹配的请求。留空表示不限。</p>
        </div>
        <div class="note note-warn">
          <strong>令牌明文只显示一次。</strong> 创建后无法再次取回，只能吊销并重新签发。请确认接收方已准备好保存。
        </div>
      </div>
      <div class="modal-foot">
        <button class="btn btn-ghost" type="button" data-action="close-overlay">取消</button>
        <button class="btn btn-primary" type="submit">${icon('key', 16)} 签发令牌</button>
      </div>
    </form>
  `);
}

async function createTokenFromForm(form) {
  const formData = new FormData(form);
  const name = String(formData.get('name') || '').trim();
  const scopes = String(formData.get('scopes') || 'read').split(',').filter(Boolean);
  const tagScope = String(formData.get('tag_scope') || '').trim();
  const expiry = String(formData.get('expires') || '30');
  if (!name) {
    showToast('请填写令牌名称', 'error');
    return;
  }
  const payload = {
    name,
    scopes,
    tag_scope: tagScope || null,
    expires_in_days: expiry === 'never' ? null : Number(expiry),
  };
  const button = form.querySelector('button[type="submit"]');
  if (button) button.disabled = true;
  try {
    const data = await api('api/admin/tokens', { method: 'POST', body: payload });
    closeOverlay();
    openTokenReveal(data.token);
    showToast('访问令牌已创建', 'success');
    loadTokens();
  } catch (error) {
    if (button) button.disabled = false;
    showToast(error.message || '创建令牌失败', 'error');
  }
}

function openTokenReveal(token) {
  const base = apiBaseUrl();
  const exampleUrl = base + '?tag=demo&limit=20';
  const curl = `curl -H "Authorization: Bearer ${token.token}" \\\n  "${exampleUrl}"`;
  openOverlay('modal', `
    <div class="modal-head">
      <div>
        <p class="kicker">令牌已创建</p>
        <h2 class="modal-title">令牌已创建</h2>
      </div>
      <button class="icon-btn" type="button" data-action="close-overlay" aria-label="关闭">${icon('x')}</button>
    </div>
    <div class="modal-body">
      <div class="note note-warn"><strong>请立即保存。</strong> 离开此窗口后，明文令牌将不再可见。</div>
      <div class="token-secret-box">
        <code id="new-token-secret">${esc(token.token)}</code>
        <button class="btn btn-ghost btn-small" type="button" data-action="copy-token">${icon('copy', 15)} 复制</button>
      </div>
      <div class="code-label">使用示例</div>
      <pre class="code-block">${esc(curl)}</pre>
      <p class="field-help">该令牌：${esc(token.name)} · ${esc((token.scopes || []).join(' + '))}${token.tag_scope ? ` · tag=${esc(token.tag_scope)}` : ''} · ${token.expires_at ? esc(fmtTime(token.expires_at, true)) + ' 过期' : '永不过期'}</p>
    </div>
    <div class="modal-foot">
      <button class="btn btn-primary" type="button" data-action="close-overlay">我已保存</button>
    </div>
  `);
}

async function copyToken() {
  const secret = document.getElementById('new-token-secret');
  if (!secret) return;
  const ok = await copyText(secret.textContent || '');
  showToast(ok ? '令牌已复制' : '复制失败，请手动选择复制', ok ? 'success' : 'error');
}

async function revokeToken(id, name) {
  if (id === null || id === undefined) return;
  const ok = await confirmDialog({
    title: '吊销访问令牌',
    message: `吊销后“${name || '该令牌'}”将立即失效，无法再用于 API 检索。此操作不可撤销。`,
    confirmLabel: '确认吊销',
    danger: true,
  });
  if (!ok) return;
  try {
    await api(`api/admin/tokens/${id}/revoke`, { method: 'POST' });
    showToast('令牌已吊销', 'success');
    loadTokens();
  } catch (error) {
    showToast(error.message || '吊销失败', 'error');
  }
}

/* ---------------------------------------------------------------------------
 * Admin accounts
 * ------------------------------------------------------------------------- */
function renderAdminsPage() {
  const main = document.getElementById('main');
  if (!main) return;
  main.innerHTML = `
    ${pageHead('', '管理员', '管理后台管理员账号；支持新建、禁用、重置密码和删除。', `
      <button class="btn btn-ghost" type="button" data-action="refresh-admins">${icon('refresh')} 刷新</button>
      <button class="btn btn-primary" type="button" data-action="new-admin">${icon('plus')} 新建管理员</button>
    `)}
    <section class="panel list-panel">
      ${panelHead('管理员账号', '所有管理员拥有相同后台权限；至少保留一个启用的管理员')}
      <div class="admin-note">
        <div class="note">当前登录账号不能禁用或删除自己。禁用管理员或重置密码会立即终止该管理员的现有会话。</div>
      </div>
      <div id="admin-region">${tableSkeleton()}</div>
      <div class="panel-foot">
        <span id="admin-summary">正在读取…</span>
        <span class="tiny-label">登录来源与远程 IP 取最近一次成功登录</span>
      </div>
    </section>
  `;
  loadAdmins();
}

async function loadAdmins() {
  const region = document.getElementById('admin-region');
  if (!region) return;
  const seq = ++state.adminsSeq;
  region.innerHTML = tableSkeleton();
  try {
    const data = await api('api/admin/admins');
    if (seq !== state.adminsSeq || state.route !== 'admins' || !state.user) return;
    state.admins = data.items || [];
    region.innerHTML = renderAdminTable(state.admins);
    const summary = document.getElementById('admin-summary');
    if (summary) summary.textContent = `共 ${fmtNumber(state.admins.length)} 个管理员`;
  } catch (error) {
    if (seq !== state.adminsSeq || state.route !== 'admins' || !state.user) return;
    region.innerHTML = `<div class="empty-state">
      <span class="empty-icon">${icon('alert', 28)}</span>
      <h3>读取管理员失败</h3>
      <p>${esc(error.message || '请稍后重试')}</p>
      <button class="btn btn-primary" type="button" data-action="refresh-admins">${icon('refresh')} 重试</button>
    </div>`;
    showToast(error.message || '读取管理员失败', 'error');
  }
}

function renderAdminTable(items) {
  if (!items.length) {
    return `<div class="empty-state">
      <span class="empty-icon">${icon('users', 28)}</span>
      <h3>还没有管理员</h3>
      <p>创建第一个管理员账号。</p>
      <button class="btn btn-primary" type="button" data-action="new-admin">${icon('plus')} 新建管理员</button>
    </div>`;
  }
  return `<div class="table-wrap">
    <table class="data-table admin-table">
      <thead>
        <tr>
          <th>管理员</th>
          <th>状态</th>
          <th>最近登录</th>
          <th>登录来源 / 远程 IP</th>
          <th>创建时间</th>
          <th class="th-right">操作</th>
        </tr>
      </thead>
      <tbody>
        ${items.map((admin) => {
          const lastLogin = admin.last_login_at ? fmtTime(admin.last_login_at, true) : '从未登录';
          const sourceIp = admin.last_login_ip || '—';
          const remoteIp = admin.last_login_remote_ip || '—';
          const actions = [
            `<button class="btn btn-ghost btn-small" type="button" data-action="reset-admin-password" data-id="${admin.id}" data-name="${attr(admin.username)}">重置密码</button>`,
          ];
          if (!admin.is_current) {
            actions.push(admin.is_active
              ? `<button class="btn btn-ghost btn-small" type="button" data-action="toggle-admin" data-id="${admin.id}" data-name="${attr(admin.username)}" data-active="0">禁用</button>`
              : `<button class="btn btn-ghost btn-small" type="button" data-action="toggle-admin" data-id="${admin.id}" data-name="${attr(admin.username)}" data-active="1">启用</button>`);
            actions.push(`<button class="btn btn-ghost btn-small btn-danger-ghost" type="button" data-action="delete-admin" data-id="${admin.id}" data-name="${attr(admin.username)}">删除</button>`);
          } else {
            actions.push('<span class="muted small">当前账号</span>');
          }
          return `<tr>
            <td>
              <div class="cell-primary">${esc(admin.username)} ${admin.is_current ? '<span class="chip">当前</span>' : ''}</div>
              <div class="cell-sub">ID #${admin.id}</div>
            </td>
            <td><span class="badge ${admin.is_active ? 'token-active' : 'token-revoked'}">${admin.is_active ? '启用' : '禁用'}</span></td>
            <td class="nowrap">${esc(lastLogin)}</td>
            <td>
              <div class="cell-primary mono">${esc(sourceIp)}</div>
              <div class="cell-sub mono">remote ${esc(remoteIp)}</div>
            </td>
            <td class="nowrap">${esc(fmtTime(admin.created_at, true))}</td>
            <td class="th-right">${actions.join(' ')}</td>
          </tr>`;
        }).join('')}
      </tbody>
    </table>
  </div>`;
}

function openAdminCreate() {
  openOverlay('modal', `
    <div class="modal-head">
      <div>
        <p class="kicker">新建管理员</p>
        <h2 class="modal-title">创建管理员账号</h2>
      </div>
      <button class="icon-btn" type="button" data-action="close-overlay" aria-label="关闭">${icon('x')}</button>
    </div>
    <form data-form="admin-create" autocomplete="off">
      <div class="modal-body">
        <div class="field">
          <label for="admin-username">用户名</label>
          <input id="admin-username" class="input" name="username" maxlength="64" required autofocus placeholder="例如：auditor">
          <p class="field-help">1–64 位字母、数字、下划线、点、@ 或连字符。</p>
        </div>
        <div class="field">
          <label for="admin-password">密码</label>
          <input id="admin-password" class="input" type="password" name="password" minlength="12" maxlength="512" required autocomplete="new-password">
          <p class="field-help">至少 12 个字符。</p>
        </div>
        <div class="field">
          <label for="admin-password-confirm">确认密码</label>
          <input id="admin-password-confirm" class="input" type="password" name="password_confirm" minlength="12" maxlength="512" required autocomplete="new-password">
        </div>
        <div class="note">新管理员创建后即可使用该用户名登录；所有管理员拥有相同的后台权限。</div>
      </div>
      <div class="modal-foot">
        <button class="btn btn-ghost" type="button" data-action="close-overlay">取消</button>
        <button class="btn btn-primary" type="submit">${icon('users', 16)} 创建管理员</button>
      </div>
    </form>
  `);
}

async function createAdminFromForm(form) {
  const formData = new FormData(form);
  const username = String(formData.get('username') || '').trim();
  const password = String(formData.get('password') || '');
  const passwordConfirm = String(formData.get('password_confirm') || '');
  if (!username) {
    showToast('请填写用户名', 'error');
    return;
  }
  if (password.length < 12) {
    showToast('密码至少 12 个字符', 'error');
    return;
  }
  if (password !== passwordConfirm) {
    showToast('两次输入的密码不一致', 'error');
    return;
  }
  const button = form.querySelector('button[type="submit"]');
  if (button) button.disabled = true;
  try {
    await api('api/admin/admins', { method: 'POST', body: { username, password } });
    closeOverlay();
    showToast(`管理员 ${username} 已创建`, 'success');
    loadAdmins();
  } catch (error) {
    if (button) button.disabled = false;
    showToast(error.message || '创建管理员失败', 'error');
  }
}

function openAdminPassword(id, username) {
  if (id === null || id === undefined) return;
  const isSelf = username === state.user?.username;
  openOverlay('modal', `
    <div class="modal-head">
      <div>
        <p class="kicker">重置密码</p>
        <h2 class="modal-title">重置管理员密码</h2>
      </div>
      <button class="icon-btn" type="button" data-action="close-overlay" aria-label="关闭">${icon('x')}</button>
    </div>
    <form data-form="admin-password" data-id="${id}" data-username="${attr(username)}" autocomplete="off">
      <div class="modal-body">
        <p class="modal-copy">目标账号：<strong>${esc(username)}</strong>。重置后该账号的现有会话会失效。</p>
        <div class="field">
          <label for="admin-new-password">新密码</label>
          <input id="admin-new-password" class="input" type="password" name="password" minlength="12" maxlength="512" required autofocus autocomplete="new-password">
          <p class="field-help">至少 12 个字符。</p>
        </div>
        <div class="field">
          <label for="admin-new-password-confirm">确认新密码</label>
          <input id="admin-new-password-confirm" class="input" type="password" name="password_confirm" minlength="12" maxlength="512" required autocomplete="new-password">
        </div>
        ${isSelf ? '<div class="note note-warn">这是当前登录账号。保存后你会被退出登录，需要使用新密码重新登录。</div>' : ''}
      </div>
      <div class="modal-foot">
        <button class="btn btn-ghost" type="button" data-action="close-overlay">取消</button>
        <button class="btn btn-primary" type="submit">${icon('lock', 16)} 更新密码</button>
      </div>
    </form>
  `);
}

async function updateAdminPasswordFromForm(form) {
  const id = Number(form.dataset.id);
  const username = form.dataset.username || '';
  const formData = new FormData(form);
  const password = String(formData.get('password') || '');
  const passwordConfirm = String(formData.get('password_confirm') || '');
  if (password.length < 12) {
    showToast('密码至少 12 个字符', 'error');
    return;
  }
  if (password !== passwordConfirm) {
    showToast('两次输入的密码不一致', 'error');
    return;
  }
  const button = form.querySelector('button[type="submit"]');
  if (button) button.disabled = true;
  try {
    const data = await api(`api/admin/admins/${id}`, { method: 'PATCH', body: { password } });
    if (data.session_invalidated) {
      closeOverlay();
      state.user = null;
      state.csrf = '';
      state.admins = [];
      if (window.history && window.history.replaceState) {
        window.history.replaceState(null, '', window.location.pathname);
      }
      renderLogin('密码已更新，请重新登录');
      showToast('密码已更新，请重新登录', 'success');
      return;
    }
    closeOverlay();
    showToast(`管理员 ${username} 的密码已更新`, 'success');
    loadAdmins();
  } catch (error) {
    if (button) button.disabled = false;
    showToast(error.message || '更新密码失败', 'error');
  }
}

async function toggleAdmin(id, username, active) {
  if (id === null || id === undefined) return;
  if (!active) {
    const ok = await confirmDialog({
      title: '禁用管理员',
      message: `禁用“${username || '该管理员'}”后，该账号将无法登录，现有会话会失效。`,
      confirmLabel: '确认禁用',
      danger: true,
    });
    if (!ok) return;
  }
  try {
    await api(`api/admin/admins/${id}`, { method: 'PATCH', body: { is_active: Boolean(active) } });
    showToast(active ? '管理员已启用' : '管理员已禁用', 'success');
    loadAdmins();
  } catch (error) {
    showToast(error.message || '更新管理员失败', 'error');
  }
}

async function deleteAdmin(id, username) {
  if (id === null || id === undefined) return;
  const ok = await confirmDialog({
    title: '删除管理员',
    message: `删除“${username || '该管理员'}”后无法恢复，现有会话会失效。`,
    confirmLabel: '确认删除',
    danger: true,
  });
  if (!ok) return;
  try {
    await api(`api/admin/admins/${id}`, { method: 'DELETE' });
    showToast('管理员已删除', 'success');
    loadAdmins();
  } catch (error) {
    showToast(error.message || '删除管理员失败', 'error');
  }
}

/* ---------------------------------------------------------------------------
 * Logs and audit
 * ------------------------------------------------------------------------- */
function stopRequestsTimer() {
  if (state.requestsTimer) {
    window.clearInterval(state.requestsTimer);
    state.requestsTimer = null;
  }
}

function startRequestsTimer() {
  stopRequestsTimer();
  if (!state.requestsAuto) return;
  state.requestsTimer = window.setInterval(() => {
    if (document.hidden) return;
    if (state.route !== 'requests' || !state.user || state.listLoading) return;
    loadRequests({ silent: true });
  }, 5000);
}

function stopLogTimer() {
  if (state.logs.timer) {
    window.clearInterval(state.logs.timer);
    state.logs.timer = null;
  }
  if (state.logs.debounce) {
    window.clearTimeout(state.logs.debounce);
    state.logs.debounce = null;
  }
}

function startLogTimer() {
  stopLogTimer();
  if (!state.logs.auto) return;
  state.logs.timer = window.setInterval(() => {
    if (document.hidden) return;
    if (state.route === 'logs' && state.logTab === 'app' && state.logs.auto) loadLogs(true);
  }, 5000);
}

function renderLogsPage() {
  stopLogTimer();
  const main = document.getElementById('main');
  if (!main) return;
  main.innerHTML = `
    ${pageHead('', '日志与审计', '应用日志用于排查服务本身的问题；审计日志用于追溯管理员在什么时间、从哪些 IP 做了什么。')}
    <div class="log-guide-grid">
      <div class="log-guide-card">
        <span class="log-guide-icon">${icon('terminal', 18)}</span>
        <div>
          <strong>应用运行日志</strong>
          <p>服务生命周期、异常、登录事件、清理任务等调试信息。按文件轮转，适合排查服务问题。</p>
        </div>
      </div>
      <div class="log-guide-card">
        <span class="log-guide-icon">${icon('shield', 18)}</span>
        <div>
          <strong>管理员操作审计</strong>
          <p>落库保存的操作留痕：谁在什么时间、从哪个来源 IP / 远程 IP，对哪个对象做了什么。适合追责和取证。</p>
        </div>
      </div>
    </div>
    <div class="tabs" role="tablist" aria-label="日志类型">
      <button class="tab ${state.logTab === 'app' ? 'active' : ''}" type="button" role="tab" aria-selected="${state.logTab === 'app' ? 'true' : 'false'}" data-action="log-tab" data-tab="app">应用运行日志</button>
      <button class="tab ${state.logTab === 'audit' ? 'active' : ''}" type="button" role="tab" aria-selected="${state.logTab === 'audit' ? 'true' : 'false'}" data-action="log-tab" data-tab="audit">管理员操作审计</button>
    </div>
    <div id="logs-content"></div>
  `;
  const content = document.getElementById('logs-content');
  if (state.logTab === 'app') {
    content.innerHTML = renderAppLogTab();
    bindAppLogControls();
    loadLogs(true);
    if (state.logs.auto) startLogTimer();
  } else {
    content.innerHTML = renderAuditTab();
    loadAudit(true);
  }
}

function renderAppLogTab() {
  const logs = state.logs;
  const options = logs.files.length
    ? logs.files
    : [{ name: 'app.log', size: 0 }];
  return `
    <section class="panel log-panel">
      <div class="log-toolbar">
        <div class="log-control">
          <label for="log-file">文件</label>
          <select id="log-file" class="select">
            ${options.map((file) => `<option value="${attr(file.name)}" ${logs.file === file.name ? 'selected' : ''}>${esc(file.name)}${file.size ? ` · ${esc(fmtBytes(file.size))}` : ''}</option>`).join('')}
          </select>
        </div>
        <div class="log-control">
          <label for="log-level">最低级别</label>
          <select id="log-level" class="select">
            <option value="">全部</option>
            ${LEVEL_ORDER.map((level) => `<option value="${level}" ${logs.level === level ? 'selected' : ''}>${level}</option>`).join('')}
          </select>
        </div>
        <div class="log-control log-search">
          <label for="log-q">关键字</label>
          <input id="log-q" class="input" type="search" placeholder="logger / message / extra" value="${attr(logs.q)}">
        </div>
        <label class="check log-auto">
          <input id="log-auto" type="checkbox" ${logs.auto ? 'checked' : ''}>
          <span>自动刷新</span>
        </label>
        <button class="btn btn-ghost btn-small" type="button" data-action="refresh-logs">${icon('refresh', 15)} 刷新</button>
        <button class="btn btn-ghost btn-small" type="button" id="logs-load-more" data-action="logs-load-more" ${logs.hasMore ? '' : 'hidden'}>加载更早</button>
      </div>
      <div id="log-console" class="log-console">${renderLogEntries(logs.entries)}</div>
      <div class="panel-foot" id="log-meta"></div>
    </section>
  `;
}

function bindAppLogControls() {
  const file = document.getElementById('log-file');
  const level = document.getElementById('log-level');
  const query = document.getElementById('log-q');
  const auto = document.getElementById('log-auto');
  if (file) file.addEventListener('change', () => { state.logs.file = file.value; loadLogs(true); });
  if (level) level.addEventListener('change', () => { state.logs.level = level.value; loadLogs(true); });
  if (query) {
    query.addEventListener('input', () => {
      if (state.logs.debounce) window.clearTimeout(state.logs.debounce);
      state.logs.debounce = window.setTimeout(() => {
        state.logs.q = query.value.trim();
        state.logs.debounce = null;
        loadLogs(true);
      }, 350);
    });
  }
  if (auto) {
    auto.addEventListener('change', () => {
      state.logs.auto = auto.checked;
      if (state.logs.auto) startLogTimer();
      else stopLogTimer();
    });
  }
}

async function loadLogs(reset = true) {
  const consoleElement = document.getElementById('log-console');
  if (!consoleElement) return;
  const logs = state.logs;
  if (logs.loading) return;
  logs.loading = true;
  const seq = (logs.seq = (logs.seq || 0) + 1);
  const offset = reset ? 0 : logs.offset + logs.limit;
  const params = new URLSearchParams();
  params.set('file', logs.file || 'app.log');
  params.set('limit', String(logs.limit));
  params.set('offset', String(offset));
  if (logs.level) params.set('level', logs.level);
  if (logs.q) params.set('q', logs.q);
  try {
    const data = await api('api/admin/logs?' + params.toString());
    if (seq !== logs.seq || state.route !== 'logs' || state.logTab !== 'app' || !state.user) return;
    logs.files = data.files || logs.files;
    if (reset) {
      logs.entries = data.entries || [];
      logs.offset = 0;
    } else {
      logs.entries = [...(data.entries || []), ...logs.entries];
      logs.offset = data.offset || offset;
    }
    logs.total = Number(data.total || 0);
    logs.hasMore = Boolean(data.has_more);
    populateLogFileSelect();
    const container = document.getElementById('log-console');
    if (container) {
      container.innerHTML = renderLogEntries(logs.entries);
      if (reset) container.scrollTop = container.scrollHeight;
    }
    renderLogMeta();
  } catch (error) {
    if (seq !== logs.seq || state.route !== 'logs' || state.logTab !== 'app' || !state.user) return;
    const container = document.getElementById('log-console');
    if (container) container.innerHTML = `<div class="log-error">${icon('alert', 16)} ${esc(error.message || '读取日志失败')}</div>`;
    showToast(error.message || '读取日志失败', 'error');
  } finally {
    logs.loading = false;
  }
}

function populateLogFileSelect() {
  const select = document.getElementById('log-file');
  if (!select || !state.logs.files.length) return;
  const selected = state.logs.file;
  select.innerHTML = state.logs.files.map((file) => `<option value="${attr(file.name)}" ${file.name === selected ? 'selected' : ''}>${esc(file.name)}${file.size ? ` · ${esc(fmtBytes(file.size))}` : ''}</option>`).join('');
  if (!state.logs.files.some((file) => file.name === selected)) {
    const fallback = state.logs.files[0].name;
    state.logs.file = fallback;
    select.value = fallback;
  }
}

function renderLogMeta() {
  const meta = document.getElementById('log-meta');
  const more = document.getElementById('logs-load-more');
  if (meta) meta.textContent = `文件 ${state.logs.file} · 共 ${fmtNumber(state.logs.total)} 条日志 · 最近 ${state.logs.entries.length} 条已加载`;
  if (more) more.hidden = !state.logs.hasMore;
}

function renderLogEntries(entries) {
  if (!entries || !entries.length) {
    return `<div class="empty-state empty-compact">
      <span class="empty-icon">${icon('terminal', 24)}</span>
      <h3>暂无日志</h3>
      <p>接收器运行后会在这里留下结构化日志。</p>
    </div>`;
  }
  return entries.map((entry) => {
    const timestamp = entry.ts ? Date.parse(entry.ts) : null;
    const extras = {};
    Object.keys(entry).forEach((key) => {
      if (['ts', 'level', 'logger', 'message', 'raw'].includes(key)) return;
      if (entry[key] === null || entry[key] === undefined) return;
      extras[key] = entry[key];
    });
    const hasExtras = Object.keys(extras).length > 0;
    const inlineExtras = Object.entries(extras).filter(([key]) => key !== 'exception').map(([key, value]) => {
      let text = typeof value === 'object' ? JSON.stringify(value) : String(value);
      if (text.length > 120) text = text.slice(0, 117) + '…';
      return `<span class="log-context-item"><b>${esc(key)}</b> ${esc(text)}</span>`;
    }).join('');
    return `<div class="log-entry">
      <div class="log-line">
        <span class="log-ts">${esc(fmtTime(timestamp, true))}</span>
        ${levelBadge(entry.level)}
        <span class="log-source">${esc(entry.logger || 'ssrf')}</span>
        <span class="log-message">${esc(entry.message || entry.raw || '')}</span>
      </div>
      ${inlineExtras ? `<div class="log-context">${inlineExtras}</div>` : ''}
      ${hasExtras ? `<details class="log-extra"><summary>完整字段</summary><pre>${esc(JSON.stringify(extras, null, 2))}</pre></details>` : ''}
    </div>`;
  }).join('');
}

function renderAuditTab() {
  return `
    <section class="panel log-panel">
      <div class="log-toolbar">
        <div class="log-control">
          <label>来源</label>
          <span class="toolbar-value">后台管理操作</span>
        </div>
        <button class="btn btn-ghost btn-small" type="button" data-action="refresh-audit">${icon('refresh', 15)} 刷新</button>
        <button class="btn btn-ghost btn-small" type="button" id="audit-load-more" data-action="audit-load-more" hidden>加载更多</button>
      </div>
      <div id="audit-region">${tableSkeleton()}</div>
      <div class="panel-foot" id="audit-meta"></div>
    </section>
  `;
}

async function loadAudit(reset = true) {
  const region = document.getElementById('audit-region');
  if (!region) return;
  const audit = state.audit;
  if (audit.loading) return;
  audit.loading = true;
  const seq = (audit.seq = (audit.seq || 0) + 1);
  const offset = reset ? 0 : audit.entries.length;
  try {
    const data = await api(`api/admin/audit?limit=${audit.limit}&offset=${offset}`);
    if (seq !== audit.seq || state.route !== 'logs' || state.logTab !== 'audit' || !state.user) return;
    if (reset) audit.entries = data.items || [];
    else audit.entries = [...audit.entries, ...(data.items || [])];
    audit.total = Number(data.total || 0);
    audit.hasMore = audit.entries.length < audit.total;
    region.innerHTML = renderAuditTable(audit.entries);
    const more = document.getElementById('audit-load-more');
    if (more) more.hidden = !audit.hasMore;
    const meta = document.getElementById('audit-meta');
    if (meta) meta.textContent = `共 ${fmtNumber(audit.total)} 条审计记录 · 最近 ${audit.entries.length} 条已加载`;
  } catch (error) {
    if (seq !== audit.seq || state.route !== 'logs' || state.logTab !== 'audit' || !state.user) return;
    region.innerHTML = `<div class="empty-state"><span class="empty-icon">${icon('alert', 28)}</span><h3>读取审计失败</h3><p>${esc(error.message || '请稍后重试')}</p></div>`;
    showToast(error.message || '读取审计失败', 'error');
  } finally {
    audit.loading = false;
  }
}

function renderAuditTable(items) {
  if (!items.length) {
    return `<div class="empty-state empty-compact"><span class="empty-icon">${icon('shield', 24)}</span><h3>暂无审计记录</h3><p>登录、令牌签发、研判和删除操作会记录在这里。</p></div>`;
  }
  return `<div class="table-wrap">
    <table class="data-table audit-table">
      <thead><tr><th>时间</th><th>操作者</th><th>动作</th><th>目标</th><th>来源 IP</th><th>远程 IP</th><th>详情</th></tr></thead>
      <tbody>
        ${items.map((item) => {
          const label = ACTION_LABELS[item.action] || item.action;
          const detail = item.detail === null || item.detail === undefined ? '' : JSON.stringify(item.detail);
          return `<tr>
            <td class="nowrap muted">${esc(fmtTime(item.created_at, true))}</td>
            <td class="mono">${esc(item.actor)}</td>
            <td><span class="badge action-badge">${esc(label)}</span></td>
            <td class="mono">${esc(item.target || '—')}</td>
            <td class="mono nowrap">${esc(item.ip || '—')}</td>
            <td class="mono nowrap">${esc(item.remote_ip || '—')}</td>
            <td class="audit-detail">${detail ? `<details><summary>查看</summary><pre>${esc(detail)}</pre></details>` : '<span class="muted">—</span>'}</td>
          </tr>`;
        }).join('')}
      </tbody>
    </table>
  </div>`;
}

function switchLogTab(tab) {
  if (!['app', 'audit'].includes(tab) || state.logTab === tab) return;
  stopLogTimer();
  state.logTab = tab;
  renderLogsPage();
}

/* ---------------------------------------------------------------------------
 * System and API contract
 * ------------------------------------------------------------------------- */
async function saveSettings(form) {
  const formData = new FormData(form);
  const splitList = (name) => String(formData.get(name) || '')
    .split(/[\n,]+/)
    .map((item) => item.trim())
    .filter(Boolean);
  const payload = {
    response_tag: String(formData.get('response_tag') || '').trim(),
    response_message: String(formData.get('response_message') || '').trim(),
    retention_days: Number(formData.get('retention_days')),
    max_body_bytes: Number(formData.get('max_body_bytes')),
    max_headers_bytes: Number(formData.get('max_headers_bytes')),
    cors: {
      enabled: formData.has('cors_enabled'),
      origin_mode: String(formData.get('cors_origin_mode') || 'wildcard'),
      allow_origins: splitList('cors_allow_origins'),
      allow_credentials: formData.has('cors_allow_credentials'),
      preflight_enabled: formData.has('cors_preflight_enabled'),
      allow_methods: splitList('cors_allow_methods'),
      allow_headers: splitList('cors_allow_headers'),
      expose_headers: splitList('cors_expose_headers'),
      max_age: Number(formData.get('cors_max_age')),
      record_preflight: formData.has('cors_record_preflight'),
      allow_private_network: formData.has('cors_allow_private_network'),
      echo_request_headers: formData.has('cors_echo_request_headers'),
    },
  };
  const button = form.querySelector('button[type="submit"]');
  if (button) button.disabled = true;
  try {
    await api('api/admin/settings', { method: 'PATCH', body: payload });
    showToast('系统配置已保存', 'success');
    renderSystemPage();
  } catch (error) {
    if (button) button.disabled = false;
    showToast(error.message || '保存设置失败', 'error');
  }
}

async function resetSettings() {
  try {
    await api('api/admin/settings/reset', { method: 'POST' });
    showToast('已恢复默认系统配置', 'success');
    renderSystemPage();
  } catch (error) {
    showToast(error.message || '恢复默认失败', 'error');
  }
}

function renderSystemPage() {
  const main = document.getElementById('main');
  if (!main) return;
  main.innerHTML = `${pageHead('', '系统设置', '运行配置、Tag 规则、监听端口与 API 约定。')}
    <div class="skeleton-grid"><div class="skeleton skeleton-chart"></div><div class="skeleton skeleton-side"></div></div>`;
  Promise.all([
    api('api/admin/system'),
    api('api/admin/settings'),
  ]).then(([system, settings]) => {
    if (state.route !== 'system' || !state.user) return;
    state.system = system;
    state.settings = settings;
    renderSystemContent(system, settings);
  }).catch((error) => {
    if (state.route !== 'system' || !state.user) return;
    main.innerHTML = `${pageHead('', '系统设置', '运行配置、Tag 规则、监听端口与 API 约定。')}
      <div class="empty-state"><span class="empty-icon">${icon('alert', 28)}</span><h3>无法读取系统信息</h3><p>${esc(error.message || '')}</p><button class="btn btn-primary" type="button" data-action="load-system">重试</button></div>`;
  });
}

function renderSystemContent(system, settings) {
  const main = document.getElementById('main');
  const config = system.config || {};
  const counts = system.counts || {};
  settings = settings || {};
  const defaults = settings.defaults || {};
  const custom = settings.custom || {};
  const cors = settings.cors || defaults.cors || {};
  const originMode = cors.origin_mode || 'wildcard';
  const corsList = (value) => (Array.isArray(value) ? value.join('\n') : '');
  const corsCsv = (value) => (Array.isArray(value) ? value.join(', ') : '');
  const prefix = config.admin_prefix || '/__ssrf';
  const origin = window.location.origin;
  const apiBase = `${origin}${prefix}/api/v1`;
  const sampleResponse = {
    'response-marker': settings.response_tag || defaults.response_tag || 'ssrf-response-marker',
    message: settings.response_message || defaults.response_message || 'SSRF test received',
    status: 'success',
    id: 1,
    request_tag: 'test-001',
    client_info: { ip: '10.0.0.1', client_ip: '203.0.113.9', port: 51234 },
    request_info: { method: 'GET', path: '/t/test-001/hello', server_port: 8879 },
  };
  const configRows = [
    ['版本', system.version],
    ['管理员账号', system.admin_user],
    ['后台路径', config.admin_prefix],
    ['HTTP 端口', `:${config.port}`],
    ['TCP 端口', config.tcp_port ? `:${config.tcp_port}` : '已关闭'],
    ['日志保留期', `${settings.retention_days} 天${Number(settings.retention_days) === 0 ? '（永久）' : ''}`],
    ['请求体上限', fmtBytes(settings.max_body_bytes)],
    ['请求头上限', fmtBytes(settings.max_headers_bytes)],
    ['CORS', cors.enabled ? `${originMode}${cors.allow_credentials ? ' + credentials' : ''}` : '关闭'],
    ['可信代理', config.trust_forwarded ? (config.trusted_proxies && config.trusted_proxies.length ? config.trusted_proxies.join(', ') : '所有来源') : '未启用'],
    ['日志级别', config.log_level],
    ['数据目录', config.data_dir],
    ['数据库大小', fmtBytes(config.database_size_bytes)],
    ['数据库记录', fmtNumber(counts.requests)],
    ['Token（有效 / 总数）', `${fmtNumber(counts.active_tokens || 0)} / ${fmtNumber(counts.tokens || 0)}`],
    ['运行时间', fmtDuration(system.uptime_seconds * 1000)],
  ];
  const filterList = [
    ['tag', '精确匹配自动提取的 tag'],
    ['ua', 'User-Agent 包含字符串'],
    ['ip', '客户端 IP 精确匹配或 CIDR'],
    ['ip_scope', 'client / remote / any'],
    ['from / to', 'ISO-8601 或 epoch 毫秒'],
    ['method', 'HTTP 方法，TCP 记录为 TCP'],
    ['status', 'new / interesting / confirmed / false_positive / ignored'],
    ['transport', 'http / tcp'],
    ['path', '路径包含字符串'],
    ['q', '跨字段关键词'],
    ['limit / offset', '分页，limit 最大 200'],
    ['sort', 'newest / oldest'],
  ];
  main.innerHTML = `
    ${pageHead('', '系统设置', '响应契约、Tag 规则、监听端口与 API 约定。')}
    <section class="panel settings-panel">
      ${panelHead('运行配置', '日志保留、采集上限与响应契约；保存后立即生效')}
      <form data-form="settings" class="settings-form" autocomplete="off">
        <div class="settings-grid">
          <div class="field">
            <label for="setting-response-tag">响应标记（response-marker）</label>
            <input id="setting-response-tag" class="input mono" name="response_tag" maxlength="128" required value="${attr(settings.response_tag)}">
            <p class="field-help">这是响应 JSON 的 response-marker 字段，不是请求 Tag。默认值：<code>${esc(defaults.response_tag)}</code> · ${custom.response_tag ? '当前为后台覆盖值' : '当前使用默认值'}</p>
          </div>
          <div class="field">
            <label for="setting-response-message">响应 message</label>
            <input id="setting-response-message" class="input" name="response_message" maxlength="256" required value="${attr(settings.response_message)}">
            <p class="field-help">默认值：<code>${esc(defaults.response_message)}</code> · ${custom.response_message ? '当前为后台覆盖值' : '当前使用默认值'}</p>
          </div>
          <div class="field">
            <label for="setting-retention-days">日志保留天数</label>
            <input id="setting-retention-days" class="input" type="number" name="retention_days" min="0" max="3650" step="1" required value="${attr(settings.retention_days)}">
            <p class="field-help">默认 <code>${esc(defaults.retention_days)}</code> 天 · ${custom.retention_days ? '当前为后台覆盖值' : '当前使用默认值'} · 0 表示永久保留</p>
          </div>
          <div class="field">
            <label for="setting-max-body-bytes">请求体保存上限（字节）</label>
            <input id="setting-max-body-bytes" class="input" type="number" name="max_body_bytes" min="1" max="10485760" step="1" required value="${attr(settings.max_body_bytes)}">
            <p class="field-help">默认 <code>${esc(defaults.max_body_bytes)}</code> 字节 · ${custom.max_body_bytes ? '当前为后台覆盖值' : '当前使用默认值'}</p>
          </div>
          <div class="field">
            <label for="setting-max-headers-bytes">请求头保存上限（字节）</label>
            <input id="setting-max-headers-bytes" class="input" type="number" name="max_headers_bytes" min="1024" max="10485760" step="1" required value="${attr(settings.max_headers_bytes)}">
            <p class="field-help">默认 <code>${esc(defaults.max_headers_bytes)}</code> 字节 · ${custom.max_headers_bytes ? '当前为后台覆盖值' : '当前使用默认值'}</p>
          </div>
        </div>
        <div class="section-heading" style="margin-top:22px">
          <span class="kicker">CORS（仅捕获路径）</span>
          <span class="muted small">管理面 /__ssrf/ 不受此配置影响；预检 OPTIONS 不属于命中证据</span>
        </div>
        <div class="settings-grid">
          <div class="field">
            <label class="check"><input type="checkbox" name="cors_enabled" ${cors.enabled ? 'checked' : ''}><span>启用捕获路径 CORS</span></label>
            <p class="field-help">关闭后捕获响应不再带 Access-Control-Allow-Origin；不会影响同源后台、管理 API 或正常 SSRF 回连记录。</p>
          </div>
          <div class="field">
            <label for="setting-cors-origin-mode">Access-Control-Allow-Origin 模式</label>
            <select id="setting-cors-origin-mode" class="input" name="cors_origin_mode">
              <option value="wildcard" ${originMode === 'wildcard' ? 'selected' : ''}>固定 *（不支持 Credentials）</option>
              <option value="echo" ${originMode === 'echo' ? 'selected' : ''}>跟随请求 Origin 回显（任意来源）</option>
              <option value="allowlist" ${originMode === 'allowlist' ? 'selected' : ''}>仅白名单 Origin（精确回显）</option>
            </select>
            <p class="field-help">“跟随请求 Origin”就是回显任意 Origin；用于渗透测试时请确认风险。Credentials 只能配合回显/白名单，不能配合 *。</p>
          </div>
          <div class="field">
            <label for="setting-cors-allow-origins">允许的 Origin（白名单，每行一个）</label>
            <textarea id="setting-cors-allow-origins" class="textarea mono" name="cors_allow_origins" rows="3" placeholder="https://xm-web.it.test.sankuai.com&#10;https://x.sankuai.com">${esc(corsList(cors.allow_origins))}</textarea>
            <p class="field-help">仅 allowlist 模式生效；必须精确到 scheme + host + 可选端口，不支持通配符。</p>
          </div>
          <div class="field">
            <label class="check"><input type="checkbox" name="cors_allow_credentials" ${cors.allow_credentials ? 'checked' : ''}><span>允许浏览器凭据（Allow-Credentials）</span></label>
            <p class="field-help">危险项：开启后允许的来源可携带 ssrf 域名匹配的 Cookie；原平台自己域名的 Cookie 不会被发送。必须使用 echo 或 allowlist，不能使用 *。</p>
          </div>
          <div class="field">
            <label class="check"><input type="checkbox" name="cors_preflight_enabled" ${cors.preflight_enabled ? 'checked' : ''}><span>处理 OPTIONS 预检</span></label>
            <p class="field-help">开启后返回 Allow-Methods / Allow-Headers；默认关闭可保持当前行为。预检不处理时浏览器会拦截非简单请求。</p>
          </div>
          <div class="field">
            <label class="check"><input type="checkbox" name="cors_record_preflight" ${cors.record_preflight ? 'checked' : ''}><span>把预检 OPTIONS 记为捕获记录</span></label>
            <p class="field-help">默认关闭：预检只用于 CORS 协商，不作为命中写入日志。开启后 OPTIONS 会出现在命中流里，可按 method=OPTIONS 过滤。</p>
          </div>
          <div class="field">
            <label for="setting-cors-allow-methods">允许的方法（逗号或换行分隔）</label>
            <input id="setting-cors-allow-methods" class="input mono" name="cors_allow_methods" value="${attr(corsCsv(cors.allow_methods))}">
            <p class="field-help">预检响应 Access-Control-Allow-Methods；默认 GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS。</p>
          </div>
          <div class="field">
            <label for="setting-cors-allow-headers">允许的请求头（* 表示回显预检请求的列表）</label>
            <input id="setting-cors-allow-headers" class="input mono" name="cors_allow_headers" value="${attr(corsCsv(cors.allow_headers))}">
            <p class="field-help">建议保持 *，这样 dx-sso、dx-sign、ck、ai、al、dt、u、uu 等自定义头以及后续新增头都能通过。</p>
          </div>
          <div class="field">
            <label for="setting-cors-expose-headers">暴露响应头</label>
            <input id="setting-cors-expose-headers" class="input mono" name="cors_expose_headers" value="${attr(corsCsv(cors.expose_headers))}">
            <p class="field-help">实际捕获响应中 JS 可读取的响应头；默认暴露两个 SSRF 响应契约头。</p>
          </div>
          <div class="field">
            <label for="setting-cors-max-age">预检缓存 Max-Age（秒）</label>
            <input id="setting-cors-max-age" class="input" type="number" name="cors_max_age" min="0" max="86400" step="1" value="${attr(cors.max_age ?? 600)}">
            <p class="field-help">浏览器预检缓存时间，0 表示不缓存；最大 86400。</p>
          </div>
          <div class="field">
            <label class="check"><input type="checkbox" name="cors_echo_request_headers" ${cors.echo_request_headers ? 'checked' : ''}><span>捕获响应 JSON 回显完整请求头</span></label>
            <p class="field-help">关闭后响应 request_info 只保留 method/path/server_port，完整请求头仍只在日志数据库中。开启 Credentials 时建议考虑关闭，避免响应把 Cookie 回传给页面。</p>
          </div>
          <div class="field">
            <label class="check"><input type="checkbox" name="cors_allow_private_network" ${cors.allow_private_network ? 'checked' : ''}><span>允许 Private Network Access</span></label>
            <p class="field-help">仅在预检带 Access-Control-Request-Private-Network 时返回 Allow-Private-Network；默认关闭，开启会扩大公网页面访问内网接收器的能力。</p>
          </div>
        </div>
        <div class="settings-actions">
          <span class="muted small">修改立即生效；日志保留 0 表示永久保留。默认值来自环境变量或内置配置。</span>
          <div class="button-row">
            <button class="btn btn-ghost btn-small" type="button" data-action="reset-settings">恢复默认</button>
            <button class="btn btn-primary btn-small" type="submit">保存配置</button>
          </div>
        </div>
      </form>
    </section>
    <div class="system-grid">
      <section class="panel">
        ${panelHead('运行参数', '接收器当前运行参数')}
        <div class="kv-list">
          ${configRows.map(([key, value]) => `<div class="kv-row"><span class="kv-key">${esc(key)}</span><span class="kv-value">${esc(value)}</span></div>`).join('')}
        </div>
      </section>
      <section class="panel">
        ${panelHead('响应示例', '稳定的响应契约；response-marker 与 message 始终位于最前')}
        <pre class="code-block">${esc(JSON.stringify(sampleResponse, null, 2))}</pre>
        <p class="field-help">兼容旧探测：响应中同时保留 <code>client_info</code> 与 <code>request_info</code>。请求头里也会回显。</p>
      </section>
    </div>
    <div class="system-grid">
      <section class="panel">
        ${panelHead('Tag 解析规则', '三种携带 tag 的方式')}
        <ol class="rule-list">
          <li><code>?tag=test-001</code>：Query 参数优先级最高。</li>
          <li><code>X-SSRF-Tag: test-001</code> 或 <code>X-Tag: test-001</code>：请求头。</li>
          <li><code>/t/test-001/…</code>：路径段；适合不能带 query 的目标。</li>
        </ol>
        <p class="field-help">tag 允许字母、数字、下划线、点、冒号和连字符，最长 64 字符。固定响应字段 <code>tag</code> 与可检索的请求 tag 是两个独立概念。TCP 回连的首行路径或查询也会按同样规则提取 tag。</p>
      </section>
      <section class="panel">
        ${panelHead('检索参数', 'API 与后台共用同一套过滤语义')}
        <div class="kv-list compact">
          ${filterList.map(([key, value]) => `<div class="kv-row"><span class="kv-key mono">${esc(key)}</span><span class="kv-value">${esc(value)}</span></div>`).join('')}
        </div>
        <p class="field-help">所有条件默认 AND 组合。带 tag 范围的令牌会在查询层额外施加 tag 限制。</p>
      </section>
    </div>
    <section class="panel">
      ${panelHead('API 访问', '令牌通过 Authorization / X-API-Key 传递')}
      <div class="api-doc-grid">
        <div>
          <div class="code-label">请求</div>
          <pre class="code-block">curl -H "Authorization: Bearer ssrf_…" \\
  "${esc(apiBase)}/requests?tag=test-001&amp;ua=Chrome&amp;limit=50"</pre>
          <div class="code-label">IP / CIDR</div>
          <pre class="code-block">curl -H "Authorization: Bearer ssrf_…" \\
  "${esc(apiBase)}/requests?ip=203.0.113.0/24&amp;ip_scope=client"</pre>
          <div class="code-label">统计</div>
          <pre class="code-block">curl -H "Authorization: Bearer ssrf_…" \\
  "${esc(apiBase)}/stats"</pre>
        </div>
        <div>
          <div class="code-label">导出</div>
          <pre class="code-block">curl -OJ -H "Authorization: Bearer ssrf_…" \\
  "${esc(apiBase)}/requests/export?format=csv&amp;tag=test-001"</pre>
          <div class="code-label">后台会话</div>
          <p class="field-help">管理后台接口使用 HttpOnly 会话 Cookie，并校验 CSRF。API 令牌不能管理令牌或删除记录。</p>
          <div class="code-label">响应结构</div>
          <pre class="code-block">{"items": [...], "total": 42,
 "limit": 50, "offset": 0, "has_more": false}</pre>
        </div>
      </div>
    </section>
    <section class="panel">
      ${panelHead('安全基线', '边界、凭据与审计')}
      <div class="security-grid">
        <div class="security-item"><span class="security-icon">${icon('lock', 18)}</span><div><strong>会话</strong><p>HttpOnly · SameSite=Lax · 可配置 Secure；接口写操作校验 CSRF。</p></div></div>
        <div class="security-item"><span class="security-icon">${icon('key', 18)}</span><div><strong>令牌</strong><p>只存 SHA-256 哈希；明文仅创建时出现一次；支持过期、吊销、tag 范围。</p></div></div>
        <div class="security-item"><span class="security-icon">${icon('shield', 18)}</span><div><strong>响应</strong><p>严格 CSP；日志与请求内容在渲染前转义；敏感请求头默认遮罩。</p></div></div>
        <div class="security-item"><span class="security-icon">${icon('clock', 18)}</span><div><strong>保留</strong><p>当前保留 ${esc(settings.retention_days)} 天，按行过期清理；应用日志按大小轮转。</p></div></div>
      </div>
    </section>
  `;
}


boot();

