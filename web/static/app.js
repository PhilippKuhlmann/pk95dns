// PK95 DNS standalone interface: the Alpine components of the pages. The markup comes from
// web/templates (PK95 UI kit, Core's design), the data from the app's own /api/* through
// pk95.api() with the session cookie and the CSRF token. Texts, sections and behaviour follow
// Core's DNS module (app/Modules/Dns), so both interfaces look and work the same.
(function () {
  'use strict';

  // --- Names and formats (Core: App\Modules\Dns\Fmt) ------------------------------------

  const STATUSES = {
    ok: 'Weitergeleitet', allowed: 'Erlaubt', blocked: 'Blockiert', blocked_service: 'Dienst blockiert',
    blocked_country: 'Land blockiert', safesearch: 'SafeSearch', rewrite: 'Eigener Eintrag', refused: 'Abgelehnt', error: 'Fehler',
  };
  const REASONS = {
    list: 'Liste', custom: 'Eigene Regel', service: 'Dienst', safesearch: 'SafeSearch', record: 'DNS-Eintrag', zone: 'Eigene Zone',
    access: 'Zugriff nicht erlaubt', any: 'ANY-Anfrage', ratelimit: 'Ratenlimit', upstream: 'Upstream nicht erreichbar', country: 'Länderfilter',
  };
  const GROUPS = [
    ['social', 'Soziale Netzwerke'], ['messenger', 'Messenger'], ['video', 'Video und Streaming'], ['music', 'Musik'],
    ['gaming', 'Spiele'], ['shopping', 'Shopping'], ['ai', 'KI-Dienste'], ['other', 'Sonstige'],
  ];
  const ENGINES = [['google', 'Google'], ['bing', 'Bing'], ['duckduckgo', 'DuckDuckGo'], ['youtube', 'YouTube'], ['yandex', 'Yandex'], ['pixabay', 'Pixabay']];
  const RANGES = [[24, '24 Std.'], [168, '7 Tage'], [720, '30 Tage']];
  const COUNTRY_MODES = [['off', 'Aus'], ['block', 'Ausgewählte Länder blockieren'], ['allow', 'Nur ausgewählte Länder erlauben']];

  // Classes of Core's components that depend on state (the static ones are in the templates).
  const SEG_ON = 'rounded-md px-3 py-1 text-sm bg-cerulean-600 text-white';
  const SEG_OFF = 'rounded-md px-3 py-1 text-sm text-gray-700 hover:bg-gray-100 dark:text-gray-300 dark:hover:bg-gray-700';
  const CHIP_ON = 'rounded-lg border transition-colors px-3 py-1.5 text-sm border-cerulean-600 bg-cerulean-600 text-white';
  const CHIP_OFF = 'rounded-lg border transition-colors px-3 py-1.5 text-sm border-gray-200 bg-white text-gray-700 hover:bg-gray-100 dark:border-gray-700 dark:bg-gray-800 dark:text-gray-300 dark:hover:bg-gray-700';
  const FIELD = 'rounded-lg shadow-xs dark:bg-gray-700 dark:text-gray-100 disabled:opacity-60 ';
  const FIELD_OK = 'border-gray-300 dark:border-gray-700 focus:border-cerulean-500 focus:ring-cerulean-500';
  const FIELD_BAD = 'border-red-500 dark:border-red-500 focus:border-red-500 focus:ring-red-500';
  const SELECT = 'w-full rounded-lg border bg-white px-3 py-2 text-base shadow-xs dark:bg-gray-700 text-gray-900 dark:text-gray-100 disabled:opacity-60 ';
  const SELECT_OK = 'border-gray-300 dark:border-gray-700 focus:border-cerulean-500 dark:focus:border-cerulean-500 focus:ring-cerulean-500';
  const SELECT_BAD = 'border-red-500 dark:border-red-500 focus:border-red-500 focus:ring-red-500';
  const AREA = 'w-full min-w-0 resize-y font-mono text-xs leading-relaxed ';

  const de = (min, max) => new Intl.NumberFormat('de-DE', { minimumFractionDigits: min, maximumFractionDigits: max });
  const INT = de(0, 0);
  const pad = (n) => String(n).padStart(2, '0');

  let regionNames = null;
  try { regionNames = new Intl.DisplayNames(['de'], { type: 'region' }); } catch { /* names stay codes */ }

  // ISO 3166-1 alpha-2: the countries that "Land ohne Anfragen hinzufügen" offers.
  const COUNTRY_CODES = ('AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ ' +
    'CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF ' +
    'GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW ' +
    'KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL ' +
    'NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST ' +
    'SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW').split(' ');

  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

  /** One entry per line (commas separate as well), trimmed, empty ones dropped. */
  const lines = (text) => String(text ?? '').split(/[\r\n,]+/).map((v) => v.trim()).filter((v) => v !== '');

  /** "aus" / "blockiert 3 Länder" / "erlaubt nur 5 Länder" (Core: Countries::modeLine). */
  const modeLine = (mode, count) => {
    const n = count === 1 ? '1 Land' : count + ' Länder';
    return mode === 'block' ? 'blockiert ' + n : mode === 'allow' ? 'erlaubt nur ' + n : 'aus';
  };

  /** The badge of a country: "blockiert" in the block list, "nicht erlaubt" outside the list in allow mode. */
  const countryBadge = (code, mode, list) => {
    const listed = (list || []).map((c) => String(c).toUpperCase()).includes(String(code).toUpperCase());
    if (mode === 'block') return listed ? 'blockiert' : null;
    if (mode === 'allow') return listed || code === '' ? null : 'nicht erlaubt';
    return null;
  };

  /** Countries split into let through and blocked, sorted by all queries (Core: CountrySplit::rows). */
  const countryRows = (countries) => {
    const rows = [];
    for (const c of countries || []) {
      const code = String(c.code || '').toUpperCase();
      if (code === '') continue;
      const passed = Math.max(0, +c.count || 0);
      const list = Math.max(0, +c.list_blocked || 0);
      const filter = Math.max(0, +c.blocked || 0);
      rows.push({ code, passed, list_blocked: list, filter_blocked: filter, blocked: list + filter,
        removed: Math.max(0, +c.removed || 0), total: passed + list + filter });
    }
    rows.sort((a, b) => b.total - a.total || (a.code < b.code ? -1 : a.code > b.code ? 1 : 0));
    return rows;
  };

  /** Whether a logged name can become a quick rule (the domain check of the app). */
  const quickable = (name) => {
    let n = String(name || '').toLowerCase();
    if (n.endsWith('.')) n = n.slice(0, -1);
    const label = '(?!-)[a-z0-9_-]{1,63}(?<!-)';
    return n.length <= 253 && new RegExp('^' + label + '(?:\\.' + label + ')*$').test(n);
  };

  /** Domains with an own rule of exactly the form the quick actions write: domain → block|allow. */
  const quickRules = (text) => {
    const rules = {};
    for (const line of String(text || '').split(/\r?\n/)) {
      const m = line.trim().match(/^(@@)?\|\|([a-z0-9.\-_]+)\^$/i);
      if (m) rules[m[2].toLowerCase()] = m[1] === '@@' ? 'allow' : 'block';
    }
    return rules;
  };

  const isBlocked = (s) => s === 'blocked' || s === 'blocked_service' || s === 'blocked_country';

  /** Shared by all pages: formats, labels and the classes of fields with an error. */
  const helpers = {
    num: (n) => INT.format(Math.round(+n || 0)),
    dec: (n, max = 1) => de(0, max).format(+n || 0),
    compact(n) {
      n = +n || 0;
      if (n >= 1e6) return this.dec(n / 1e6) + ' Mio.';
      if (n >= 10000) return this.dec(n / 1e3) + ' Tsd.';
      return this.num(n);
    },
    pct(p) {
      p = +p || 0;
      if (p === 0) return '0 %';
      if (p < 0.1) return '<0,1 %';
      return this.dec(p) + ' %';
    },
    share(part, total) { return this.pct(total > 0 ? part / total * 100 : 0); },
    ms(v) {
      if (v === null || v === undefined) return '–';
      if (v < 0.1) return '<0,1 ms';
      if (v < 10) return this.dec(v, 1) + ' ms';
      if (v < 1000) return Math.round(v) + ' ms';
      return this.dec(v / 1000, 2) + ' s';
    },
    stamp(ts) { const d = new Date(+ts); return pad(d.getDate()) + '.' + pad(d.getMonth() + 1) + '. ' + pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds()); },
    dateTime(ts) { const d = new Date(+ts); return pad(d.getDate()) + '.' + pad(d.getMonth() + 1) + '.' + d.getFullYear() + ', ' + pad(d.getHours()) + ':' + pad(d.getMinutes()); },
    when(ts) {
      const d = new Date(+ts);
      const time = pad(d.getHours()) + ':' + pad(d.getMinutes());
      return d.toDateString() === new Date().toDateString() ? time : pad(d.getDate()) + '.' + pad(d.getMonth() + 1) + '., ' + time;
    },
    plural(n, one, many) { return this.num(n) + ' ' + (n === 1 ? one : many); },
    statusLabel: (s) => STATUSES[s] || s,
    reasonLabel: (r) => REASONS[r] || r,
    badge(s) {
      if (isBlocked(s)) return 'bg-rose-100 text-rose-800 dark:bg-rose-900/70 dark:text-rose-100';
      if (s === 'allowed') return 'bg-green-100 text-green-800 dark:bg-green-900/70 dark:text-green-100';
      if (s === 'safesearch' || s === 'rewrite') return 'bg-cerulean-100 text-cerulean-800 dark:bg-cerulean-900 dark:text-cerulean-100';
      if (s === 'refused' || s === 'error') return 'bg-amber-100 text-amber-900 dark:bg-amber-900/70 dark:text-amber-100';
      return 'bg-gray-100 text-gray-700 dark:bg-gray-700 dark:text-gray-200';
    },
    isBlocked,
    dot: (tone) => ({ good: 'bg-green-500', warn: 'bg-amber-500', bad: 'bg-rose-500' })[tone] || 'bg-gray-400 dark:bg-gray-500',
    /** A host name that may only wrap after a dot or colon (escaped, for x-html). */
    breakable: (text) => String(text ?? '').split(/(?<=[.:])/).map(esc).join('<wbr>'),
    cname(code) {
      if (!code) return 'Unbekannt';
      if (code === 'LAN') return 'Lokales Netz';
      try { return (regionNames && regionNames.of(String(code).toUpperCase())) || code; } catch { return code; }
    },
    flag(code) {
      const c = String(code || '').toUpperCase();
      return /^[A-Z]{2}$/.test(c) ? String.fromCodePoint(...[...c].map((ch) => 0x1f1a5 + ch.charCodeAt(0))) : '';
    },
    clabel(code) { return (this.flag(code) + ' ' + this.cname(code)).trim(); },
    modeLine,
    quickable,
    inp(key) { return FIELD + (this.errors[key] ? FIELD_BAD : FIELD_OK); },
    sel(key) { return SELECT + (this.errors[key] ? SELECT_BAD : SELECT_OK); },
    area(key) { return AREA + FIELD + (this.errors[key] ? FIELD_BAD : FIELD_OK); },

    /** pk95.api() with a JSON content type also on bodiless writes (the app checks it). */
    call(path, { method = 'GET', body } = {}) {
      const headers = method !== 'GET' && body === undefined ? { 'Content-Type': 'application/json' } : {};
      return pk95.api(path, { method, body, headers });
    },
    /** The text of a failed request: the app's error, or that it cannot be reached. */
    message(e) { return e && e.status ? e.message : 'PK95 DNS ist nicht erreichbar.'; },
    /**
     * Like Core's succeeded(): field errors go to "<prefix><field>" (map renames them), the
     * app's error to a toast.
     */
    fail(e, prefix = 'form.', map = (f) => f) {
      const fields = (e && e.data && typeof e.data === 'object' && e.data.fields) || {};
      const errors = { ...this.errors };
      for (const [field, msg] of Object.entries(fields)) errors[prefix + map(field)] = msg;
      this.errors = errors;
      pk95.notice('error', this.message(e));
    },
  };

  /** Repeats fn every ms while the tab is visible (Core: wire:poll). */
  const every = (ms, fn) => setInterval(() => { if (!document.hidden) fn(); }, ms);

  /** Writes the filters of a page into the address (Core: #[Url]). */
  const syncQuery = (params) => {
    const u = new URL(window.location.href);
    for (const [k, v] of Object.entries(params)) {
      if (v === null || v === undefined || v === '' || v === false) u.searchParams.delete(k);
      else u.searchParams.set(k, String(v));
    }
    window.history.replaceState(null, '', u.pathname + u.search + u.hash);
  };
  const query = (key, fallback = '') => new URL(window.location.href).searchParams.get(key) ?? fallback;
  const qs = (params) => {
    const p = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) if (v !== '' && v !== null && v !== undefined && v !== 'all') p.set(k, String(v));
    const s = p.toString();
    return s === '' ? '' : '?' + s;
  };

  // --- Übersicht (Core: Overview) --------------------------------------------------------

  const PAUSES = [[1, '1 Minute'], [10, '10 Minuten'], [60, '1 Stunde'], [480, '8 Stunden'], [1440, '24 Stunden'], [0, 'Bis zum Einschalten']];
  const SEGMENTS = [['upstream', 'fill-cerulean-500'], ['cached', 'fill-emerald-400'], ['blocked', 'fill-rose-500']];

  const niceStep = (max, ticks) => {
    if (max <= 0) return 1;
    const raw = max / ticks;
    const pow = 10 ** Math.floor(Math.log10(raw));
    const n = raw / pow;
    return Math.max(1, (n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10) * pow);
  };
  const r1 = (v) => Math.round(v * 10) / 10;

  const overview = () => ({
    ...helpers,
    RANGES, PAUSES, SEG_ON, SEG_OFF,
    errors: {},
    hours: 24,
    status: null,
    stats: null,
    geo: null,
    loadError: null,
    busy: false,

    init() {
      const h = parseInt(query('hours', '24'), 10);
      this.hours = RANGES.some(([v]) => v === h) ? h : 24;
      this.load();
      every(10000, () => this.load());
    },
    async load() {
      const hours = this.hours;
      const [status, stats] = await Promise.allSettled([this.call('/api/status'), this.call('/api/stats?hours=' + hours)]);
      if (hours !== this.hours) return;
      this.status = status.status === 'fulfilled' ? status.value : null;
      this.stats = stats.status === 'fulfilled' ? stats.value : null;
      const failed = [status, stats].find((r) => r.status === 'rejected');
      this.loadError = failed ? this.message(failed.reason) : null;
      // the filter of the country badges, only when the stats know countries
      if (this.stats && ('top_countries' in this.stats || 'top_countries_allowed' in this.stats)) {
        try { this.geo = await this.call('/api/geo'); } catch { this.geo = null; }
      }
    },
    async setRange(h) {
      this.hours = RANGES.some(([v]) => v === h) ? h : 24;
      syncQuery({ hours: this.hours === 24 ? '' : this.hours });
      this.busy = true;
      await this.load();
      this.busy = false;
    },
    async protection(body, notice) {
      try {
        await this.call('/api/protection', { method: 'POST', body });
        pk95.notice('success', notice);
        this.load();
      } catch (e) { this.fail(e, ''); }
    },
    enable() { this.protection({ enabled: true }, 'Schutz ist eingeschaltet.'); },
    pause(min) {
      const p = PAUSES.find(([m]) => m === min);
      if (!p) return;
      this.protection({ enabled: false, minutes: min }, min === 0 ? 'Schutz ist ausgeschaltet.' : 'Schutz pausiert für ' + p[1] + '.');
    },
    logUrl(params) { return '/log' + qs(params); },
    barWidth(count, rows) {
      const max = Math.max(0, ...rows.map((r) => r.count));
      return max ? r1(count / max * 100) : 0;
    },

    get prot() {
      const p = (this.status && this.status.protection) || {};
      const until = +p.paused_until || 0;
      if (until > Date.now()) return { state: 'paused', until };
      return { state: p.enabled ? 'on' : 'off', until: 0 };
    },
    get failing() {
      return ((this.status && this.status.upstreams) || []).filter((u) => !u.ok && !((u.queries || 0) === 0 && (u.last_error || '') === ''));
    },
    get t() { return (this.stats && this.stats.totals) || {}; },
    get rangeLabel() { return (RANGES.find(([h]) => h === this.hours) || RANGES[0])[1]; },
    get geoMode() { return (this.geo && this.geo.mode) || 'off'; },
    get countryTile() {
      const t = this.t;
      return t.country_blocked !== undefined && ((+t.country_blocked || 0) > 0 || this.geoMode !== 'off');
    },

    /** The stacked bar chart as SVG markup (Core: Overview::chart, rendered there on the server). */
    get chartSvg() {
      const series = (this.stats && this.stats.series) || [];
      const daily = (this.stats && this.stats.granularity) === 'day';
      const width = 1000, height = 220, m = { top: 8, right: 4, bottom: 22, left: 46 };
      const plotW = width - m.left - m.right, plotH = height - m.top - m.bottom;
      const max = Math.max(0, ...series.map((b) => +b.queries || 0));
      const step = niceStep(max, 4);
      const top = Math.max(step, Math.ceil(max / step) * step);
      const y = (v) => m.top + plotH - (v / top) * plotH;
      const n = Math.max(1, series.length);
      const slot = plotW / n;
      const barW = Math.min(24, Math.max(1.5, slot - (slot > 6 ? 2 : 0.5)));
      const hasCache = series.some((b) => 'cached' in b);
      let out = '';
      for (let v = 0; v <= top + 0.001; v += step) {
        const gy = r1(y(v)) + 0.5;
        out += '<line x1="' + m.left + '" x2="' + (width - m.right) + '" y1="' + gy + '" y2="' + gy + '" class="' +
          (v === 0 ? 'stroke-gray-300 dark:stroke-gray-600' : 'stroke-gray-100 dark:stroke-gray-700') + '"/>';
        out += '<text x="' + (m.left - 8) + '" y="' + (gy + 4) + '" text-anchor="end" class="fill-current text-[11px]">' + esc(this.compact(v)) + '</text>';
      }
      const labelEvery = Math.max(1, Math.ceil(n / Math.max(1, Math.floor(plotW / 80))));
      const week = !daily && n > 48;
      let labels = '', bars = '';
      series.forEach((b, i) => {
        const at = new Date(+b.t);
        const x = m.left + slot * i;
        if (week ? at.getHours() === 0 : i % labelEvery === 0) {
          const text = daily || week ? pad(at.getDate()) + '.' + pad(at.getMonth() + 1) + '.' : pad(at.getHours()) + ':' + pad(at.getMinutes());
          labels += '<text x="' + r1(x + slot / 2) + '" y="' + (height - 6) + '" text-anchor="middle" class="fill-current text-[11px]">' + text + '</text>';
        }
        const queries = Math.max(0, +b.queries || 0);
        const blocked = Math.max(0, Math.min(queries, +b.blocked || 0));
        const cached = hasCache ? Math.max(0, Math.min(queries - blocked, +b.cached || 0)) : 0;
        const values = { upstream: queries - blocked - cached, cached, blocked };
        const bx = r1(x + (slot - barW) / 2);
        let segs = '', base = 0;
        for (const [key, cls] of SEGMENTS) {
          if (values[key] > 0) {
            const segTop = y(base + values[key]);
            segs += '<rect x="' + bx + '" y="' + r1(segTop) + '" width="' + r1(barW) + '" height="' + r1(Math.max(1, y(base) - segTop)) + '" class="' + cls + '" pointer-events="none"/>';
            base += values[key];
          }
        }
        const end = new Date(+b.t + 3600000);
        const label = daily ? pad(at.getDate()) + '.' + pad(at.getMonth() + 1) + '.' + at.getFullYear()
          : this.stamp(+b.t).slice(0, 13) + ' bis ' + pad(end.getHours()) + ':' + pad(end.getMinutes());
        const title = label + '\n' + this.num(queries) + ' Anfragen, davon ' + (hasCache ? this.num(cached) + ' aus dem Cache, ' : '') + this.num(blocked) + ' blockiert';
        bars += '<g class="group" data-tip="' + esc(title) + '"><rect x="' + r1(x) + '" y="' + m.top + '" width="' + r1(slot) + '" height="' + (plotH + 1) +
          '" class="fill-transparent group-hover:fill-gray-100 dark:group-hover:fill-gray-700/50"/>' + segs + '</g>';
      });
      return '<svg viewBox="0 0 ' + width + ' ' + height + '" class="mt-3 w-full text-gray-500 dark:text-gray-400" role="img" aria-label="' +
        (hasCache ? 'Anfragen im Zeitverlauf: vom Upstream, aus dem Cache und blockiert' : 'Anfragen im Zeitverlauf, beantwortet und blockiert') + '">' +
        out + labels + bars + '</svg>';
    },

    /** The top lists as pairs, allowed (left) and blocked (right) (Core: Overview::topLists). */
    get topCards() {
      const s = this.stats || {};
      const list = (key) => (Array.isArray(s[key]) ? s[key] : []);
      const client = (c) => {
        const count = +c.count || 0, blocked = +c.blocked || 0;
        return { ip: String(c.ip || ''), name: String(c.name || ''), count, blocked, allowed: Math.max(0, count - blocked) };
      };
      const label = (r) => ({ label: r.name !== '' ? r.name : r.ip, sub: r.name !== '' ? r.ip : null });
      const top20 = (rows, key) => rows.filter((r) => r[key] > 0).sort((a, b) => b[key] - a[key]).slice(0, 20);
      const clients = list('top_clients').map(client);
      const isNew = 'top_allowed' in s;
      const cards = [
        { key: 'domains-allowed', title: isNew ? 'Häufigste Domains erlaubt' : 'Häufigste Domains', empty: 'Noch keine Anfragen', bar: 'bg-cerulean-500',
          rows: list(isNew ? 'top_allowed' : 'top_domains').map((d) => ({ label: d.name, count: +d.count || 0, href: this.logUrl({ search: d.name, status: 'allowed' }) })) },
        { key: 'domains-blocked', title: 'Häufigste Domains blockiert', empty: 'Noch nichts blockiert', bar: 'bg-rose-500',
          rows: list('top_blocked').map((d) => ({ label: d.name, count: +d.count || 0, href: this.logUrl({ search: d.name, status: 'blocked' }) })) },
      ];
      if ('top_countries_allowed' in s || 'top_countries' in s) {
        const withAllowed = (rows) => rows.map((r) => ({ ...r, allowed: Math.max(0, r.passed - r.filter_blocked) }));
        const all = withAllowed(countryRows(list('top_countries')));
        const allowed = 'top_countries_allowed' in s ? withAllowed(countryRows(list('top_countries_allowed'))) : all;
        const blocked = 'top_countries_blocked' in s ? withAllowed(countryRows(list('top_countries_blocked'))) : all;
        const geoList = (this.geo && this.geo.countries) || [];
        const row = (r, count) => ({ label: this.clabel(r.code), count, href: '/countries', badge: countryBadge(r.code, this.geoMode, geoList) });
        cards.push(
          { key: 'countries-allowed', title: 'Häufigste Länder erlaubt', empty: 'Noch keine Anfragen', bar: 'bg-cerulean-500',
            rows: top20(allowed, 'allowed').map((r) => row(r, r.allowed)) },
          { key: 'countries-blocked', title: 'Häufigste Länder blockiert', empty: 'Noch nichts blockiert', bar: 'bg-rose-500',
            rows: top20(blocked, 'blocked').map((r) => row(r, r.blocked)),
            footer: { text: 'Länderfilter: ' + modeLine(this.geoMode, geoList.length), href: '/countries', link: 'Alle Länder' } },
        );
      }
      const cAllowed = 'top_clients_allowed' in s ? list('top_clients_allowed').map(client) : top20(clients, 'allowed');
      const cBlocked = 'top_clients_blocked' in s ? list('top_clients_blocked').map(client) : top20(clients, 'blocked');
      cards.push(
        { key: 'clients-allowed', title: 'Clients mit den meisten erlaubten Anfragen', empty: 'Noch keine Anfragen', bar: 'bg-cerulean-500',
          rows: cAllowed.map((r) => ({ ...label(r), count: r.allowed, note: this.num(r.blocked) + ' blockiert', href: this.logUrl({ client: r.ip }) })) },
        { key: 'clients-blocked', title: 'Clients mit den meisten Blockierungen', empty: 'Noch nichts blockiert', bar: 'bg-rose-500',
          rows: cBlocked.map((r) => ({ ...label(r), count: r.blocked, note: 'von ' + this.num(r.count) + ' Anfragen', href: this.logUrl({ client: r.ip, status: 'blocked' }) })) },
        { key: 'upstreams', title: 'Upstreams', empty: 'Noch keine Anfragen', bar: 'bg-cerulean-500', span: 'md:col-span-2',
          rows: list('top_upstreams').map((u) => ({ label: u.address, count: +u.count || 0, note: this.ms(u.avg_ms) })) },
      );
      return cards;
    },
  });

  // --- Abfragen (Core: QueryLog) ---------------------------------------------------------

  const FILTERS = [['all', 'Alle Anfragen'], ['blocked', 'Blockiert'], ['country', 'Land blockiert'], ['allowed', 'Erlaubt'], ['rewritten', 'Umgeschrieben'], ['failed', 'Fehlgeschlagen']];

  const queryLog = () => ({
    ...helpers,
    FILTERS,
    errors: {},
    search: '',
    client: '',
    status: 'all',
    auto: false,
    rows: [],
    nextBefore: 0,
    loadError: null,
    loaded: false,
    busy: false,
    moreBusy: false,
    rules: {},
    logOff: false,
    seq: 0,

    init() {
      this.search = query('search');
      this.client = query('client');
      const st = query('status', 'all');
      this.status = FILTERS.some(([k]) => k === st) ? st : 'all';
      this.reload(false);
      this.loadRules();
      this.call('/api/settings').then((s) => { this.logOff = !!s && s.querylog_enabled === false; }).catch(() => {});
      every(5000, () => { if (this.auto) this.reload(false); });
    },
    get filtered() { return this.search !== '' || this.client !== '' || this.status !== 'all'; },
    async reload(dim) {
      syncQuery({ search: this.search.trim(), client: this.client.trim(), status: this.status === 'all' ? '' : this.status });
      const seq = ++this.seq;
      if (dim) this.busy = true;
      try {
        const d = await this.call('/api/querylog' + qs({ limit: 50, search: this.search.trim(), client: this.client.trim(), status: this.status }));
        if (seq !== this.seq) return;
        this.rows = (d && d.items) || [];
        this.nextBefore = (d && +d.next_before) || 0;
        this.loadError = null;
      } catch (e) {
        if (seq !== this.seq) return;
        this.rows = [];
        this.nextBefore = 0;
        this.loadError = this.message(e);
      } finally {
        if (seq === this.seq) { this.busy = false; this.loaded = true; }
      }
    },
    async more() {
      if (this.nextBefore <= 0) return;
      this.moreBusy = this.busy = true;
      const seq = ++this.seq;
      try {
        const d = await this.call('/api/querylog' + qs({ limit: 50, search: this.search.trim(), client: this.client.trim(), status: this.status, before: this.nextBefore }));
        if (seq !== this.seq) return;
        // older pages would slide away under an auto refresh of the first page
        this.auto = false;
        this.rows = [...this.rows, ...((d && d.items) || [])];
        this.nextBefore = (d && +d.next_before) || 0;
      } catch (e) {
        pk95.notice('error', this.message(e));
      } finally {
        this.moreBusy = this.busy = false;
      }
    },
    async loadRules() {
      try { this.rules = quickRules((await this.call('/api/rules')).text); } catch { /* no quick rules then */ }
    },
    toggleAuto() {
      this.auto = !this.auto;
      if (this.auto) this.reload(false);
    },
    filterClient(ip) { this.client = ip; this.reload(true); },
    resetFilters() { this.search = ''; this.client = ''; this.status = 'all'; this.reload(true); },
    own(r) { return this.rules[r.name] || null; },
    detail(r) {
      return [
        r.reason ? this.reasonLabel(r.reason) : null,
        r.list_name || null,
        r.service || null,
        r.status === 'blocked_country' && r.country ? this.clabel(r.country) : null,
      ].filter(Boolean).join(' · ');
    },
    async quick(domain, action) {
      try {
        await this.call('/api/rules/quick', { method: 'POST', body: { domain, action } });
      } catch (e) {
        // no field for these errors on this page: the toast carries the reason
        const fields = (e && e.data && e.data.fields) || {};
        pk95.notice('error', Object.values(fields)[0] || this.message(e));
        return;
      }
      pk95.notice('success', action === 'block' ? domain + ' wird blockiert.' : action === 'allow' ? domain + ' ist erlaubt.' : 'Eigene Regel für ' + domain + ' entfernt.');
      this.loadRules();
    },
    async clear() {
      try {
        await this.call('/api/querylog', { method: 'DELETE' });
        this.rows = [];
        this.nextBefore = 0;
        pk95.notice('success', 'Abfragelog geleert.');
      } catch (e) { this.fail(e); }
    },
  });

  // --- Blocklisten (Core: Lists) ---------------------------------------------------------

  const lists = () => ({
    ...helpers,
    KINDS: [['block', 'Blocklisten'], ['allow', 'Erlaubnislisten']],
    INTRO: {
      block: 'Domains aus diesen Listen werden blockiert. Die Listen werden regelmäßig neu geladen (Einstellungen → Listen).',
      allow: 'Domains aus diesen Listen werden nie blockiert, auch wenn eine Blockliste sie enthält.',
    },
    errors: {},
    lists: [],
    catalogAll: [],
    editing: null,
    form: { name: '', url: '', kind: 'block', enabled: true },
    saving: false,
    loaded: false,
    loadError: null,
    watchUntil: 0,

    init() {
      this.load();
      // poll while a list downloads (Core: wire:poll.2s)
      every(2000, () => { if (this.lists.some((l) => l.updating) || Date.now() < this.watchUntil) this.load(); });
    },
    async load() {
      try {
        this.lists = (await this.call('/api/lists')) || [];
        this.loadError = null;
      } catch (e) {
        this.loadError = this.message(e);
      }
      this.loaded = true;
    },
    group(kind) { return this.lists.filter((l) => l.kind === kind); },
    get catalog() {
      const known = this.lists.map((l) => l.url);
      return this.catalogAll.filter((c) => !known.includes(c.url));
    },
    watch() { this.watchUntil = Date.now() + 10000; },
    async create(kind) {
      this.errors = {};
      this.form = { name: '', url: '', kind: kind === 'allow' ? 'allow' : 'block', enabled: true };
      this.editing = 'new';
      if (!this.catalogAll.length) {
        try { this.catalogAll = (await this.call('/api/lists/catalog')) || []; } catch { /* the form works without */ }
      }
    },
    edit(l) {
      this.errors = {};
      this.form = { name: l.name, url: l.url, kind: l.kind, enabled: !!l.enabled };
      this.editing = String(l.id);
    },
    pick(c) {
      this.form = { name: c.name, url: c.url, kind: c.kind, enabled: true };
      this.errors = {};
    },
    cancel() { this.editing = null; },
    async save() {
      if (this.saving) return;
      const body = { name: this.form.name.trim(), url: this.form.url.trim(), kind: this.form.kind, enabled: !!this.form.enabled };
      this.errors = {};
      this.saving = true;
      try {
        if (this.editing === 'new') await this.call('/api/lists', { method: 'POST', body });
        else await this.call('/api/lists/' + this.editing, { method: 'PUT', body });
        pk95.notice('success', body.enabled ? 'Gespeichert. Die Liste wird geladen.' : 'Gespeichert.');
        this.editing = null;
        this.watch();
        this.load();
      } catch (e) {
        this.fail(e);
      } finally {
        this.saving = false;
      }
    },
    async toggle(l) {
      try {
        await this.call('/api/lists/' + l.id, { method: 'PUT', body: { name: l.name, url: l.url, kind: l.kind, enabled: !l.enabled } });
        this.watch();
        this.load();
      } catch (e) { this.fail(e); }
    },
    async refreshList(id) {
      try {
        await this.call('/api/lists/' + id + '/refresh', { method: 'POST' });
        pk95.notice('success', 'Die Liste wird neu geladen.');
        this.watch();
        this.load();
      } catch (e) { this.fail(e); }
    },
    async refreshAll() {
      try {
        await this.call('/api/lists/refresh', { method: 'POST' });
        pk95.notice('success', 'Alle aktiven Listen werden neu geladen.');
        this.watch();
        this.load();
      } catch (e) { this.fail(e); }
    },
    async remove(id) {
      try {
        await this.call('/api/lists/' + id, { method: 'DELETE' });
        pk95.notice('success', 'Liste entfernt.');
        this.load();
      } catch (e) { this.fail(e); }
    },
  });

  // --- Eigene Regeln (Core: Rules) -------------------------------------------------------

  const rules = () => ({
    ...helpers,
    TYPES: ['A', 'AAAA', 'CNAME', 'HTTPS', 'MX', 'TXT', 'PTR', 'SRV'],
    SYNTAX: [
      ['||example.com^', 'Blockiert example.com und alle Subdomains'],
      ['example.com', 'Blockiert genau example.com (auch |example.com^)'],
      ['*.example.com', 'Blockiert alle Subdomains, nicht example.com selbst'],
      ['@@||example.com^', 'Erlaubt example.com und alle Subdomains (@@ vor jeder Form erlaubt statt zu blockieren)'],
      ['||ads*.example.com^', '* steht für beliebige Zeichen im Namen'],
      ['/^ad[0-9]+\\./', 'Regulärer Ausdruck (RE2) auf den Namen, mit @@ davor erlaubt er'],
      ['0.0.0.0 tracker.example.com', 'Hosts-Schreibweise: blockiert genau diese Namen (auch 127.0.0.1, ::, ::1)'],
      ['192.0.2.5 nas.muster.example', 'Hosts-Schreibweise mit anderer Adresse: antwortet mit dieser Adresse'],
      ['||example.com^$important', 'Gilt auch gegen Erlaubnisregeln'],
      ['||example.com^$dnstype=AAAA|HTTPS', 'Nur für diese Abfragetypen (~AAAA schließt einen Typ aus)'],
      ['! Kommentar', 'Kommentar, ebenso # am Zeilenanfang und leere Zeilen'],
    ],
    errors: {},
    text: '',
    saved: '',
    ruleCount: 0,
    invalid: [],
    check: { name: '', type: 'A', client: '' },
    result: null,
    loaded: false,
    loadError: null,
    saving: false,
    checking: false,

    init() {
      this.retry();
      // standalone: keep unsaved rules from getting lost (the old interface had it)
      window.addEventListener('beforeunload', (e) => { if (this.dirty) e.preventDefault(); });
    },
    get dirty() { return this.loaded && this.text !== this.saved; },
    apply(d) {
      this.text = this.saved = String((d && d.text) || '');
      this.ruleCount = +(d && d.rule_count) || 0;
      this.invalid = (d && d.invalid) || [];
    },
    async retry() {
      if (this.loaded) return;
      try {
        this.apply(await this.call('/api/rules'));
        this.loaded = true;
        this.loadError = null;
      } catch (e) {
        this.loadError = this.message(e);
      }
    },
    shortcut(e) {
      if ((e.ctrlKey || e.metaKey) && !e.altKey && String(e.key).toLowerCase() === 's') {
        e.preventDefault();
        this.save();
      }
    },
    async save() {
      if (!this.loaded || this.saving) return;
      this.errors = {};
      this.saving = true;
      try {
        this.apply(await this.call('/api/rules', { method: 'PUT', body: { text: this.text } }));
        let text = 'Gespeichert: ' + this.plural(this.ruleCount, 'Regel', 'Regeln') + ' aktiv.';
        if (this.invalid.length) text += ' ' + this.plural(this.invalid.length, 'Zeile wird', 'Zeilen werden') + ' ignoriert.';
        pk95.notice('success', text);
      } catch (e) {
        this.fail(e, '');
      } finally {
        this.saving = false;
      }
    },
    async runCheck() {
      this.result = null;
      this.errors = {};
      this.checking = true;
      try {
        this.result = await this.call('/api/check' + qs({ name: this.check.name.trim(), type: this.check.type, client: this.check.client.trim() }));
      } catch (e) {
        this.fail(e, 'check.');
      } finally {
        this.checking = false;
      }
    },
    /** The answer comes from an own DNS entry or zone: there is nothing to block or allow. */
    ownAnswer(r) { return r.reason === 'record' || r.reason === 'zone'; },
    /** Standalone: block or allow the checked name (the old interface had it). */
    async quickFromCheck(action) {
      const domain = this.result.name.replace(/\.$/, '');
      try {
        await this.call('/api/rules/quick', { method: 'POST', body: { domain, action } });
      } catch (e) {
        const fields = (e && e.data && e.data.fields) || {};
        pk95.notice('error', Object.values(fields)[0] || this.message(e));
        return;
      }
      pk95.notice('success', action === 'block' ? domain + ' wird blockiert.' : domain + ' ist erlaubt.');
      try { this.apply(await this.call('/api/rules')); } catch { /* the check below still runs */ }
      this.runCheck();
    },
  });

  // --- DNS-Einträge (Core: Records) ------------------------------------------------------

  const RECORD_TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'SRV', 'PTR'];
  const PRIVATE_SUFFIXES = ['lan', 'home', 'internal', 'local', 'localdomain', 'home.arpa', 'test', 'example', 'invalid',
    'intranet', 'corp', 'private', 'in-addr.arpa', 'ip6.arpa'];
  const DEFAULT_TTL = 300;
  const emptyRecord = (type = 'A') => ({ name: '', type, value: '', ttl: String(DEFAULT_TTL), priority: '10', weight: '0', port: '', ptr: false, enabled: true, managed_by: '' });

  /** Reverse name of an IPv4 or IPv6 address, or null (standalone: an IP typed as PTR name). */
  const reverseName = (ip) => {
    const v4 = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (v4) return v4.slice(1).every((p) => +p <= 255) ? v4.slice(1).reverse().map((p) => String(+p)).join('.') + '.in-addr.arpa' : null;
    if (!/^[0-9a-f:]+$/i.test(ip) || !ip.includes(':')) return null;
    const halves = ip.split('::');
    if (halves.length > 2) return null;
    const left = halves[0] ? halves[0].split(':') : [];
    const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
    const missing = 8 - left.length - right.length;
    if (missing < 0 || (halves.length === 1 && missing !== 0)) return null;
    const groups = [...left, ...Array(missing).fill('0'), ...right];
    if (groups.some((g) => g.length < 1 || g.length > 4)) return null;
    return groups.map((g) => g.padStart(4, '0')).join('').split('').reverse().join('.') + '.ip6.arpa';
  };

  const records = () => ({
    ...helpers,
    TYPES: RECORD_TYPES,
    TYPE_LABELS: [
      ['A', 'A – IPv4-Adresse'], ['AAAA', 'AAAA – IPv6-Adresse'], ['CNAME', 'CNAME – Alias auf einen anderen Namen'], ['MX', 'MX – Mailserver'],
      ['TXT', 'TXT – Text'], ['SRV', 'SRV – Dienst mit Port'], ['PTR', 'PTR – Rückwärtsauflösung'],
    ],
    VALUE_HELP: {
      A: 'IPv4-Adresse, etwa 192.0.2.10.',
      AAAA: 'IPv6-Adresse, etwa 2001:db8::10.',
      CNAME: 'Der Name, auf den dieser Name zeigt, etwa nas.muster.example. Neben einem CNAME darf es für denselben Namen keinen anderen Eintrag geben.',
      MX: 'Hostname des Mailservers, etwa mail.muster.example (keine IP-Adresse).',
      TXT: 'Beliebiger Text, höchstens 4000 Zeichen, etwa für SPF oder Verifizierungen.',
      SRV: 'Hostname des Servers, der den Dienst anbietet (keine IP-Adresse).',
      PTR: 'Der Hostname, den die Rückwärtsauflösung liefern soll.',
    },
    PLACEHOLDER: { A: '192.0.2.10', AAAA: '2001:db8::10', CNAME: 'nas.muster.example', MX: 'mail.muster.example', SRV: 'ldap.muster.example', PTR: 'nas.muster.example' },
    errors: {},
    zone: '',
    type: '',
    q: '',
    zones: [],
    rows: [],
    forwards: null,
    editing: null,
    form: emptyRecord(),
    zoneEditing: null,
    zoneForm: { name: '', ttl: String(DEFAULT_TTL), primary_ns: '', enabled: true },
    saving: false,
    loaded: false,
    loadError: null,
    busy: false,
    seq: 0,

    init() {
      const type = query('type');
      this.type = RECORD_TYPES.includes(type) ? type : '';
      const zone = query('zone');
      this.zone = /^\d+$/.test(zone) ? zone : '';
      this.q = query('q');
      this.refresh(false);
    },
    get filtered() { return this.zone !== '' || this.type !== '' || this.q.trim() !== ''; },
    get nameHelp() {
      switch (this.form.type) {
        case 'SRV': return 'Dienst, Protokoll und Domain, etwa _ldap._tcp.muster.example.';
        case 'PTR': return 'Rückwärts-Name, etwa 10.2.0.192.in-addr.arpa. Für A/AAAA-Einträge geht das einfacher mit „Rückwärtsauflösung“.';
        default: return 'Voller Hostname wie nas.muster.example oder *.muster.example für alle Namen darunter. Liegt der Name in einer Zone, gehört der Eintrag zu ihr.';
      }
    },
    async refresh(dim) {
      syncQuery({ zone: this.zone, type: this.type, q: this.q.trim() });
      const seq = ++this.seq;
      if (dim) this.busy = true;
      const [zones, rows, settings] = await Promise.allSettled([
        this.call('/api/zones'),
        this.call('/api/records' + qs({ zone_id: this.zone, type: this.type, q: this.q.trim() })),
        this.call('/api/settings'),
      ]);
      if (seq !== this.seq) return;
      this.zones = zones.status === 'fulfilled' ? zones.value || [] : [];
      this.rows = rows.status === 'fulfilled' ? rows.value || [] : [];
      // conditional forwarding (read-only here); a failure only hides the section
      this.forwards = settings.status === 'fulfilled' && settings.value ? (settings.value.conditional || []) : null;
      const failed = [zones, rows].find((r) => r.status === 'rejected');
      this.loadError = failed ? this.message(failed.reason) : null;
      this.loaded = true;
      this.busy = false;
    },
    resetFilters() { this.zone = ''; this.type = ''; this.q = ''; this.refresh(true); },
    showZone(id) { this.zone = String(id); this.refresh(true); },
    zoneLabel(id) {
      if (id === 0) return 'Einzeleintrag';
      const z = this.zones.find((x) => +x.id === id);
      return z ? z.name : '#' + id;
    },
    isPublicZone(name) {
      const n = String(name || '').trim().toLowerCase().replace(/\.+$/, '');
      if (n === '') return false;
      return !PRIVATE_SUFFIXES.some((s) => n === s || n.endsWith('.' + s));
    },
    chips(r) {
      if (r.type === 'MX') return ['Priorität ' + r.priority];
      if (r.type === 'SRV') return ['Priorität ' + r.priority, 'Gewicht ' + r.weight, 'Port ' + r.port];
      return [];
    },
    deleteText(r) {
      if (r.managed_by === 'core') {
        return { title: 'Eintrag von Core löschen?', text: r.name + ' (' + r.type + ') hat PK95 Core für eine ausgerollte App angelegt. Core kann ihn wieder anlegen, etwa beim DNS-Abgleich nach einer neuen LAN-IP. Dauerhaft abschalten lässt sich das unter Automatik.' };
      }
      const value = r.value.length > 60 ? r.value.slice(0, 60) + '...' : r.value;
      return { title: 'Eintrag löschen?', text: r.name + ' (' + r.type + ' → ' + value + ') wird gelöscht.' };
    },
    zoneGone(z) {
      const count = +z.record_count || 0;
      const gone = count > 0 ? ' und ' + (count === 1 ? 'ihr Eintrag' : 'ihre ' + this.num(count) + ' Einträge') : '';
      return 'Die Zone ' + z.name + gone + ' werden gelöscht.';
    },

    // records
    create() {
      this.errors = {};
      this.zoneEditing = null;
      this.form = emptyRecord(RECORD_TYPES.includes(this.type) ? this.type : 'A');
      this.editing = 'new';
    },
    edit(r) {
      this.errors = {};
      this.zoneEditing = null;
      this.form = {
        name: r.name, type: r.type, value: r.value, ttl: String(+r.ttl || 0), priority: String(+r.priority || 0), weight: String(+r.weight || 0),
        port: r.type === 'SRV' ? String(+r.port || 0) : '', ptr: !!r.ptr, enabled: !!r.enabled, managed_by: r.managed_by || '',
      };
      this.editing = String(r.id);
    },
    cancel() { this.editing = null; this.zoneEditing = null; },
    recordBody() {
      this.errors = {};
      const f = this.form;
      const type = RECORD_TYPES.includes(f.type) ? f.type : 'A';
      const numbers = { ttl: String(DEFAULT_TTL) };
      if (type === 'MX' || type === 'SRV') numbers.priority = '0';
      if (type === 'SRV') Object.assign(numbers, { weight: '0', port: '' });
      const values = { priority: 0, weight: 0, port: 0 };
      const errors = {};
      for (const [field, def] of Object.entries(numbers)) {
        let raw = String(f[field] ?? '').trim();
        raw = raw === '' ? def : raw;
        if (!/^\d+$/.test(raw)) { errors['form.' + field] = 'Bitte eine ganze Zahl angeben.'; continue; }
        values[field] = parseInt(raw, 10);
      }
      if (Object.keys(errors).length) { this.errors = errors; return null; }
      let name = String(f.name).trim().toLowerCase();
      if (type === 'PTR') name = reverseName(name) || name;
      const value = String(f.value ?? '');
      return {
        name, type, value: type === 'TXT' ? value.replace(/^[\r\n]+|[\r\n]+$/g, '') : value.trim(),
        ttl: values.ttl, priority: values.priority, weight: values.weight, port: values.port,
        ptr: (type === 'A' || type === 'AAAA') && !!f.ptr, enabled: !!f.enabled, managed_by: f.managed_by || '',
      };
    },
    async save() {
      if (this.saving) return;
      const body = this.recordBody();
      if (body === null) return;
      this.saving = true;
      try {
        if (this.editing === 'new') await this.call('/api/records', { method: 'POST', body });
        else await this.call('/api/records/' + this.editing, { method: 'PUT', body });
        pk95.notice('success', 'Gespeichert.');
        this.editing = null;
        this.refresh(false);
      } catch (e) {
        this.fail(e);
      } finally {
        this.saving = false;
      }
    },
    async toggle(r) {
      const body = { name: r.name, type: r.type, value: r.value, ttl: +r.ttl, priority: +r.priority || 0, weight: +r.weight || 0, port: +r.port || 0,
        ptr: !!r.ptr, enabled: !r.enabled, managed_by: r.managed_by || '' };
      try {
        await this.call('/api/records/' + r.id, { method: 'PUT', body });
        this.refresh(false);
      } catch (e) { this.fail(e); }
    },
    async remove(id) {
      try {
        await this.call('/api/records/' + id, { method: 'DELETE' });
        pk95.notice('success', 'Eintrag gelöscht.');
        if (this.editing === String(id)) this.editing = null;
        this.refresh(false);
      } catch (e) { this.fail(e); }
    },

    // zones
    createZone() {
      this.errors = {};
      this.editing = null;
      this.zoneForm = { name: '', ttl: String(DEFAULT_TTL), primary_ns: '', enabled: true };
      this.zoneEditing = 'new';
    },
    editZone(z) {
      this.errors = {};
      this.editing = null;
      this.zoneForm = { name: z.name, ttl: String(+z.ttl || 0), primary_ns: z.primary_ns, enabled: !!z.enabled };
      this.zoneEditing = String(z.id);
    },
    async saveZone() {
      if (this.saving) return;
      this.errors = {};
      let ttl = String(this.zoneForm.ttl ?? '').trim();
      ttl = ttl === '' ? String(DEFAULT_TTL) : ttl;
      if (!/^\d+$/.test(ttl)) { this.errors = { 'zoneForm.ttl': 'Bitte eine ganze Zahl angeben.' }; return; }
      const clean = (s) => String(s || '').trim().toLowerCase().replace(/\.+$/, '');
      const body = { name: clean(this.zoneForm.name), ttl: parseInt(ttl, 10), primary_ns: clean(this.zoneForm.primary_ns), enabled: !!this.zoneForm.enabled };
      const isNew = this.zoneEditing === 'new';
      this.saving = true;
      try {
        const res = isNew ? await this.call('/api/zones', { method: 'POST', body }) : await this.call('/api/zones/' + this.zoneEditing, { method: 'PUT', body });
        const moved = isNew ? +(res && res.record_count) || 0 : 0;
        pk95.notice('success', moved > 0 ? 'Zone angelegt. ' + this.plural(moved, 'vorhandener Eintrag gehört', 'vorhandene Einträge gehören') + ' jetzt zu ihr.' : 'Gespeichert.');
        this.zoneEditing = null;
        this.refresh(false);
      } catch (e) {
        this.fail(e, 'zoneForm.');
      } finally {
        this.saving = false;
      }
    },
    async toggleZone(z) {
      try {
        await this.call('/api/zones/' + z.id, { method: 'PUT', body: { name: z.name, ttl: +z.ttl, primary_ns: z.primary_ns, enabled: !z.enabled } });
        this.refresh(false);
      } catch (e) { this.fail(e, 'zoneForm.'); }
    },
    async removeZone(id) {
      try {
        await this.call('/api/zones/' + id, { method: 'DELETE' });
        pk95.notice('success', 'Zone entfernt.');
        if (this.zone === String(id)) this.zone = '';
        if (this.zoneEditing === String(id)) this.zoneEditing = null;
        this.refresh(false);
      } catch (e) { this.fail(e, 'zoneForm.'); }
    },
  });

  // --- Dienste (Core: Services) ----------------------------------------------------------

  /** Services sorted by name and grouped in the order of GROUPS. */
  const groupServices = (list) => {
    const known = GROUPS.map(([k]) => k);
    const sorted = [...list].sort((a, b) => a.name.localeCompare(b.name, 'de', { sensitivity: 'base' }));
    return GROUPS.map(([key, label]) => ({
      key, label, services: sorted.filter((s) => (known.includes(s.group) ? s.group : 'other') === key),
    })).filter((g) => g.services.length);
  };

  const services = () => ({
    ...helpers,
    errors: {},
    services: [],
    blocked: [],
    saved: [],
    loaded: false,
    loadError: null,
    saving: false,

    init() { this.retry(); },
    get groups() { return groupServices(this.services); },
    get dirty() { return [...this.blocked].sort().join(',') !== [...this.saved].sort().join(','); },
    async retry() {
      if (this.loaded) return;
      try {
        const d = await this.call('/api/services');
        this.services = d.services || [];
        this.blocked = [...(d.blocked || [])];
        this.saved = [...this.blocked];
        this.loaded = true;
        this.loadError = null;
      } catch (e) {
        this.loadError = e && e.status ? e.message : 'Die blockierten Dienste konnten nicht geladen werden.';
      }
    },
    onCount(g) { return g.services.filter((s) => this.blocked.includes(s.id)).length; },
    group(g, on) {
      const ids = g.services.map((s) => s.id);
      this.blocked = on ? [...new Set([...this.blocked, ...ids])] : this.blocked.filter((id) => !ids.includes(id));
    },
    async save() {
      if (!this.loaded || this.saving) return;
      this.errors = {};
      this.saving = true;
      try {
        const d = await this.call('/api/services', { method: 'PUT', body: { blocked: [...this.blocked] } });
        this.blocked = [...(d.blocked || [])];
        this.saved = [...this.blocked];
        pk95.notice('success', this.blocked.length ? this.plural(this.blocked.length, 'Dienst', 'Dienste') + ' blockiert.' : 'Keine Dienste blockiert.');
      } catch (e) {
        this.fail(e, '', (f) => f.replace(/^blocked\..*$/, 'blocked'));
      } finally {
        this.saving = false;
      }
    },
  });

  // --- Länder (Core: Countries) ----------------------------------------------------------

  const countries = () => ({
    ...helpers,
    RANGES, MODES: COUNTRY_MODES, CHIP_ON, CHIP_OFF,
    errors: {},
    geo: null,
    list: null,
    hours: 24,
    q: '',
    onlyBlocked: false,
    mode: 'off',
    selected: [],
    saved: { mode: 'off', countries: [] },
    resolveBlocked: false,
    showFilter: false,
    loaded: false,
    loadError: null,
    busy: false,
    saving: false,
    sent: [],

    init() {
      const h = parseInt(query('hours', '24'), 10);
      this.hours = RANGES.some(([v]) => v === h) ? h : 24;
      this.q = query('q');
      this.onlyBlocked = query('geblockt') === '1';
      this.$watch('onlyBlocked', () => this.syncUrl());
      this.load();
    },
    syncUrl() { syncQuery({ hours: this.hours === 24 ? '' : this.hours, q: this.q.trim(), geblockt: this.onlyBlocked ? '1' : '' }); },
    apply(g) {
      this.mode = COUNTRY_MODES.some(([m]) => m === g.mode) ? g.mode : 'off';
      this.selected = (g.countries || []).filter((c) => typeof c === 'string').map((c) => c.toUpperCase());
      this.saved = { mode: this.mode, countries: [...this.selected] };
      this.resolveBlocked = !!g.resolve_blocked;
      if (!this.loaded) this.showFilter = this.mode !== 'off';
      this.loaded = true;
    },
    async load() {
      try {
        const [geo, list] = await Promise.all([this.call('/api/geo'), this.call('/api/countries?hours=' + this.hours)]);
        this.geo = geo;
        if (!this.loaded) this.apply(geo);
        this.list = list;
        this.loadError = null;
      } catch (e) {
        this.loadError = this.message(e);
      }
    },
    async setRange(h) {
      this.hours = h;
      this.syncUrl();
      this.busy = true;
      await this.load();
      this.busy = false;
    },
    resetSearch() { this.q = ''; this.onlyBlocked = false; this.syncUrl(); },
    get rows() {
      const list = [...((this.list && this.list.countries) || [])];
      const known = list.map((c) => String(c.code || '').toUpperCase());
      // chosen countries without traffic stay in the table, so they can be unchecked
      for (const code of this.selected) if (!known.includes(code)) list.push({ code, count: 0, blocked: 0, removed: 0 });
      return countryRows(list);
    },
    get shown() {
      const needle = this.q.trim().toLowerCase();
      return this.rows.filter((r) => (needle === '' || (r.code + ' ' + this.cname(r.code)).toLowerCase().includes(needle))
        && (!this.onlyBlocked || r.blocked > 0));
    },
    get unknown() { return +(this.list && this.list.unknown) || 0; },
    get unknownBlocked() { return +(this.list && this.list.unknown_blocked) || 0; },
    get max() { return Math.max(0, ...this.rows.map((r) => r.total)); },
    get filterColumn() { return this.mode !== 'off' || this.rows.some((r) => r.filter_blocked > 0); },
    get cutCount() { return this.rows.filter((r) => this.cutOff(r)).length; },
    get attribution() {
      return String((this.geo && this.geo.attribution) || 'IP-Geolocation by DB-IP (https://db-ip.com)').replace(/\s*\(https:\/\/db-ip\.com\)/, '');
    },
    get addOptions() {
      const have = this.rows.map((r) => r.code);
      return COUNTRY_CODES.filter((c) => !have.includes(c)).map((c) => [c, this.clabel(c)])
        .sort((a, b) => this.cname(a[0]).localeCompare(this.cname(b[0]), 'de'));
    },
    /** allow mode: countries with traffic that are not checked would be cut off */
    cutOff(r) { return this.mode === 'allow' && r.passed > 0 && !this.selected.includes(r.code); },
    rowBadge(r) { return countryBadge(r.code, this.mode, this.selected); },
    barPart(v) { return this.max > 0 ? r1(v / this.max * 100) : 0; },
    dbDate(d) {
      const m = String(d).match(/^(\d{4})-(\d{2})-(\d{2})/);
      return m ? m[3] + '.' + m[2] + '.' + m[1] : d;
    },
    add(code) {
      code = String(code || '').toUpperCase();
      if (COUNTRY_CODES.includes(code) && !this.selected.includes(code)) this.selected.push(code);
    },
    async setResolve(value) {
      this.resolveBlocked = value; // follow the checkbox, so setting it back on an error redraws it
      try {
        const g = await this.call('/api/geo', { method: 'PUT', body: { ...this.saved, resolve_blocked: value } });
        this.resolveBlocked = g && 'resolve_blocked' in g ? !!g.resolve_blocked : value;
        pk95.notice('success', value ? 'PK95 DNS ermittelt jetzt die Länder geblockter Domains.' : 'Länder geblockter Domains werden nicht mehr ermittelt.');
      } catch (e) {
        this.resolveBlocked = !value;
        this.fail(e, '');
      }
    },
    async save() {
      if (this.saving) return;
      this.errors = {};
      this.sent = [...new Set(this.selected.map((c) => c.toUpperCase()))].sort();
      this.saving = true;
      try {
        const g = await this.call('/api/geo', { method: 'PUT', body: { mode: this.mode, countries: this.sent, resolve_blocked: this.resolveBlocked } });
        this.apply(g);
        this.geo = g;
        pk95.notice('success', 'Länderfilter gespeichert: ' + modeLine(this.mode, this.selected.length) + '.');
        this.load();
      } catch (e) {
        // "countries.N" → the row of that country
        this.fail(e, '', (f) => {
          const m = f.match(/^countries\.(\d+)$/);
          return m && this.sent[+m[1]] ? 'country.' + this.sent[+m[1]] : f;
        });
      } finally {
        this.saving = false;
      }
    },
  });

  // --- Clients (Core: Clients) -----------------------------------------------------------

  const engineDefaults = () => Object.fromEntries(ENGINES.map(([k]) => [k, true]));

  const clients = () => ({
    ...helpers,
    ENGINES,
    errors: {},
    clients: [],
    recent: [],
    services: [],
    editing: null,
    form: null,
    saving: false,
    loaded: false,
    loadError: null,

    init() { this.load(); },
    async load() {
      try {
        const d = await this.call('/api/clients');
        this.clients = d.clients || [];
        this.recent = d.recent || [];
        this.loadError = null;
      } catch (e) {
        this.loadError = this.message(e);
      }
      this.loaded = true;
      if (!this.services.length) {
        try { this.services = (await this.call('/api/services')).services || []; } catch { /* names stay ids */ }
      }
    },
    get serviceGroups() { return groupServices(this.services); },
    get serviceNames() { return Object.fromEntries(this.services.map((s) => [s.id, s.name])); },
    create(ip, name) {
      this.errors = {};
      this.form = {
        name: name || '', ids: ip || '', use_global_settings: true, filtering_enabled: true,
        safesearch: { enabled: false, ...engineDefaults() }, use_global_services: true, blocked_services: [],
      };
      this.editing = 'new';
    },
    edit(c) {
      this.errors = {};
      const ss = {};
      for (const [k, v] of Object.entries(c.safesearch || {})) ss[k] = !!v;
      this.form = {
        name: c.name, ids: (c.ids || []).join('\n'), use_global_settings: !!c.use_global_settings, filtering_enabled: !!c.filtering_enabled,
        safesearch: { enabled: false, ...engineDefaults(), ...ss }, use_global_services: !!c.use_global_services, blocked_services: [...(c.blocked_services || [])],
      };
      this.editing = String(c.id);
    },
    cancel() { this.editing = null; },
    async save() {
      if (this.saving) return;
      const f = this.form;
      const body = {
        name: f.name.trim(), ids: lines(f.ids), use_global_settings: !!f.use_global_settings, filtering_enabled: !!f.filtering_enabled,
        safesearch: Object.fromEntries(Object.entries(f.safesearch).map(([k, v]) => [k, !!v])),
        use_global_services: !!f.use_global_services, blocked_services: [...f.blocked_services],
      };
      this.errors = {};
      this.saving = true;
      try {
        if (this.editing === 'new') await this.call('/api/clients', { method: 'POST', body });
        else await this.call('/api/clients/' + this.editing, { method: 'PUT', body });
        pk95.notice('success', 'Gespeichert.');
        this.editing = null;
        this.load();
      } catch (e) {
        this.fail(e, 'form.', (fld) => fld.replace(/^(ids|safesearch|blocked_services)\..*$/, '$1'));
      } finally {
        this.saving = false;
      }
    },
    async remove(id) {
      try {
        await this.call('/api/clients/' + id, { method: 'DELETE' });
        pk95.notice('success', 'Client gelöscht.');
        this.load();
      } catch (e) { this.fail(e); }
    },
  });

  // --- Einstellungen (Core: Settings) ----------------------------------------------------

  const LISTS = ['upstreams', 'fallback', 'bootstrap', 'private_upstreams', 'allowed_clients', 'disallowed_clients'];
  const INTS = ['upstream_timeout_ms', 'cache_size', 'cache_min_ttl', 'cache_max_ttl', 'blocked_ttl', 'ratelimit', 'querylog_hours', 'stats_days', 'lists_update_hours'];
  const SECTIONS = {
    upstreams: ['upstreams', 'fallback', 'bootstrap', 'encrypted_only', 'upstream_mode', 'upstream_timeout_ms', 'dnssec'],
    routing: ['conditional', 'private_ptr', 'private_upstreams'],
    cache: ['cache_enabled', 'cache_size', 'cache_min_ttl', 'cache_max_ttl'],
    blocking: ['blocking_mode', 'blocking_ipv4', 'blocking_ipv6', 'blocked_ttl', 'disable_ipv6'],
    access: ['allowed_clients', 'disallowed_clients', 'ratelimit', 'refuse_any'],
    log: ['querylog_enabled', 'querylog_hours', 'anonymize_ip', 'stats_days'],
    safesearch: ['safesearch'],
    lists: ['lists_update_hours'],
  };
  const NOTICES = {
    upstreams: 'Upstreams gespeichert.', routing: 'Weiterleitungen gespeichert.', cache: 'Cache-Einstellungen gespeichert.',
    blocking: 'Antworten gespeichert.', access: 'Zugriff gespeichert.', log: 'Log und Statistik gespeichert.',
    safesearch: 'SafeSearch gespeichert.', lists: 'Aktualisierung der Listen gespeichert.',
  };
  let rowKey = 0;
  const blankRow = (c) => String(c.domain || '').trim() === '' && String(c.upstream || '').trim() === '';

  const toForm = (v) => {
    const s = { ...v };
    for (const key of LISTS) if (key in s) s[key] = (s[key] || []).join('\n');
    s.conditional = (v.conditional || []).map((c) => ({ key: ++rowKey, domain: String(c.domain || ''), upstream: String(c.upstream || '') }));
    const ss = {};
    for (const [k, val] of Object.entries(v.safesearch || {})) ss[k] = !!val;
    s.safesearch = { enabled: false, ...engineDefaults(), ...ss };
    return s;
  };
  const toApi = (form) => {
    const s = { ...form };
    for (const key of LISTS) if (key in s) s[key] = lines(s[key]);
    for (const key of INTS) if (key in s) s[key] = parseInt(s[key], 10) || 0;
    s.conditional = (form.conditional || []).filter((c) => !blankRow(c)).map((c) => ({ domain: c.domain.trim(), upstream: c.upstream.trim() }));
    s.safesearch = Object.fromEntries(Object.entries(form.safesearch || {}).map(([k, v]) => [k, !!v]));
    for (const key of ['blocking_ipv4', 'blocking_ipv6', 'blocking_mode', 'upstream_mode']) if (key in s) s[key] = String(s[key] ?? '').trim();
    return s;
  };

  const settings = () => ({
    ...helpers,
    ENGINES,
    MODES: [
      ['load_balance', 'Lastverteilung (schnellere Upstreams öfter)'],
      ['parallel', 'Parallel (alle fragen, schnellste Antwort gewinnt)'],
      ['sequential', 'Der Reihe nach'],
    ],
    BLOCKING: [
      ['null_ip', 'Null-Adresse (0.0.0.0 und ::)'], ['nxdomain', 'Domain existiert nicht (NXDOMAIN)'],
      ['refused', 'Anfrage ablehnen (REFUSED)'], ['custom_ip', 'Eigene Adresse'],
    ],
    errors: {},
    s: {},
    status: null,
    testResults: null,
    testing: false,
    saving: false,
    loaded: false,
    loadError: null,

    init() {
      this.retry();
      this.loadStatus();
    },
    async loadStatus() {
      try { this.status = await this.call('/api/status'); } catch { this.status = null; }
    },
    async retry() {
      if (this.loaded) return;
      try {
        this.s = toForm(await this.call('/api/settings'));
        this.loaded = true;
        this.loadError = null;
        // links like /settings#weiterleitung: the section exists only now
        const hash = window.location.hash;
        if (/^#[a-z-]+$/.test(hash)) this.$nextTick(() => document.querySelector(hash)?.scrollIntoView());
      } catch (e) {
        this.loadError = this.message(e);
      }
    },
    /** Removes the field errors of these keys ("s.<key>" and "s.<key>.…"). */
    forgetErrors(keys) {
      const errors = {};
      for (const [field, msg] of Object.entries(this.errors)) if (!keys.includes(field.split('.')[1] || '')) errors[field] = msg;
      this.errors = errors;
    },
    mapField(field) {
      const list = field.match(new RegExp('^(' + LISTS.join('|') + '|safesearch)\\..+$'));
      if (list) return list[1];
      const row = field.match(/^conditional\.(\d+)$/);
      return row ? 'conditional.' + row[1] + '.domain' : field;
    },
    async save(section) {
      if (!this.loaded || !SECTIONS[section] || this.saving) return;
      const keys = SECTIONS[section];
      this.forgetErrors(keys);
      if (keys.includes('conditional')) {
        // blank rows are dropped here too, so "conditional.N" errors land on their row
        this.s.conditional = this.s.conditional.filter((c) => !blankRow(c));
      }
      const all = toApi(this.s);
      const body = Object.fromEntries(keys.filter((k) => k in all).map((k) => [k, all[k]]));
      this.saving = true;
      try {
        const res = toForm(await this.call('/api/settings', { method: 'PUT', body }));
        // only this section: unsaved input elsewhere stays
        for (const k of keys) if (k in res) this.s[k] = res[k];
        pk95.notice('success', NOTICES[section]);
        this.loadStatus();
      } catch (e) {
        this.fail(e, 's.', (f) => this.mapField(f));
      } finally {
        this.saving = false;
      }
    },
    addConditional() { this.s.conditional.push({ key: ++rowKey, domain: '', upstream: '' }); },
    removeConditional(i) {
      this.s.conditional.splice(i, 1);
      // errors are keyed by row index: after re-indexing they would sit on the wrong row
      this.forgetErrors(['conditional']);
    },
    async test() {
      this.testResults = null;
      if (!this.loaded) return;
      const upstreams = [...new Set([...lines(this.s.upstreams), ...lines(this.s.fallback)])].slice(0, 20);
      if (!upstreams.length) {
        this.errors = { ...this.errors, 's.upstreams': 'Bitte mindestens einen Upstream eintragen.' };
        return;
      }
      this.testing = true;
      try {
        const res = await this.call('/api/upstreams/test', { method: 'POST', body: { upstreams, bootstrap: lines(this.s.bootstrap) } });
        this.testResults = (res && res.results) || [];
      } catch (e) {
        this.fail(e, 's.', (f) => this.mapField(f));
      } finally {
        this.testing = false;
      }
    },
    async remove(path, notice) {
      try {
        await this.call(path, { method: 'DELETE' });
        pk95.notice('success', notice);
        this.loadStatus();
      } catch (e) { this.fail(e); }
    },
    clearCache() { this.remove('/api/cache', 'Cache geleert.'); },
    clearLog() { this.remove('/api/querylog', 'Abfragelog geleert.'); },
    resetStats() { this.remove('/api/stats', 'Statistik zurückgesetzt.'); },
  });

  // --- Konto (standalone only: password change) ------------------------------------------

  const account = () => ({
    ...helpers,
    errors: {},
    current: '',
    next: '',
    repeat: '',
    saving: false,

    async save() {
      if (this.saving) return;
      const errors = {};
      if (this.current === '') errors.current = 'Bitte gib dein aktuelles Passwort ein.';
      if ([...this.next].length < 12) errors.new = 'Das neue Passwort braucht mindestens 12 Zeichen.';
      else if (this.next !== this.repeat) errors.repeat = 'Die beiden Passwörter stimmen nicht überein.';
      this.errors = errors;
      if (Object.keys(errors).length) return;
      this.saving = true;
      try {
        await this.call('/api/password', { method: 'POST', body: { current: this.current, new: this.next } });
        // write-only: the fields are emptied, nothing is kept
        this.current = this.next = this.repeat = '';
        pk95.notice('success', 'Dein Passwort wurde geändert.');
      } catch (e) {
        this.fail(e, '');
      } finally {
        this.saving = false;
      }
    },
  });

  document.addEventListener('alpine:init', () => {
    const components = { overview, queryLog, lists, rules, records, services, countries, clients, settings, account };
    for (const [name, fn] of Object.entries(components)) window.Alpine.data(name, fn);
  });
})();
