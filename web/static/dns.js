// PK95 DNS: what every page of the interface shares, in plain JS on top of pk95-ui.js (PK95
// Design), which brings dialogs, confirm, toast, tables, charts, dropdowns and the connection
// notice. The pages render on the server from the API; actions call /api/* with the session
// cookie and the CSRF token, then reload the page part [data-page] (swap) and show a message.
// A page's own behaviour is static/pages/<page>.js; it uses window.dns.
(() => {
    'use strict';

    const $ = (sel, root = document) => root.querySelector(sel);
    const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
    const ui = () => window.pk95ui;
    const toast = (kind, text) => ui().toast(kind, text);

    // ------------------------------------------------------------------ the API

    class ApiError extends Error {
        constructor(status, message, data) {
            super(message);
            this.status = status;
            this.data = data;
        }
    }

    const csrf = () => $('meta[name="csrf-token"]')?.content || $('input[name="csrf_token"]')?.value || '';

    // api: JSON in and out. Without a connection the design's notice appears; an expired
    // session (401) goes to the login, or with unsaved input shows a notice (loggedOut). Signed in
    // again in another tab, a refused write fetches the new CSRF token and is sent once more.
    async function api(path, { method = 'GET', body, again = false } = {}) {
        const headers = { Accept: 'application/json', 'X-CSRF-Token': csrf() };
        // every write is JSON, also without a body (the API refuses other types with 415)
        if (method !== 'GET') headers['Content-Type'] = 'application/json';
        let res;
        try {
            res = await fetch(path, { method, credentials: 'same-origin', headers, body: body === undefined ? undefined : JSON.stringify(body) });
        } catch {
            ui().checkConnection();
            throw new ApiError(0, 'PK95 DNS ist gerade nicht erreichbar. Deine Eingaben bleiben stehen.');
        }
        const text = await res.text();
        let data = null;
        try { data = text ? JSON.parse(text) : null; } catch { data = text; }
        if (res.status === 401 && !path.startsWith('/login')) loggedOut();
        if (res.status === 403 && method !== 'GET' && !again && !path.startsWith('/login') && await freshToken()) {
            return api(path, { method, body, again: true });
        }
        if (res.ok) $('[data-logged-out]')?.remove();
        if (!res.ok) throw new ApiError(res.status, (data && typeof data === 'object' && (data.error || data.message)) || 'Fehler ' + res.status + '.', data);
        return data;
    }

    // ------------------------------------------------------------------ unsaved changes

    // Forms with data-form="<name>" note their unsaved changes (dialogs have pk95-ui's own).
    const formKey = (form) => (form.hasAttribute('data-form') ? '[data-form="' + form.getAttribute('data-form') + '"]' : null);
    for (const name of ['input', 'change']) {
        document.addEventListener(name, (e) => {
            const form = e.target.closest?.('[data-page] form[data-form]');
            if (form) form.dataset.dirty = '1';
        });
    }
    document.addEventListener('reset', (e) => { if (e.target.dataset) delete e.target.dataset.dirty; });
    const saved = (form) => { if (form) delete form.dataset.dirty; };
    const unsaved = () => !!document.querySelector('[data-page] form[data-dirty], dialog[open][data-dirty]');

    // loggedOut: the session is gone (a restart, idle too long). With unsaved input the page stays
    // and says so, the login opens beside it; otherwise straight to the login.
    function loggedOut() {
        if (!unsaved()) {
            location.href = '/login';
            return;
        }
        if ($('[data-logged-out]')) return;
        const note = document.createElement('div');
        note.className = 'pk-note pk-note--red';
        note.setAttribute('role', 'alert');
        note.dataset.loggedOut = '';
        note.innerHTML = '<div><b>Du bist abgemeldet</b>Kopiere deine Eingaben und melde dich neu an.</div>' +
            '<a class="pk-btn pk-btn--plain pk-btn--small" href="/login" target="_blank" rel="noopener">Neu anmelden</a>';
        ($('dialog[open] .pk-dialog__body') || $('[data-page]'))?.prepend(note);
    }

    // freshToken: the CSRF token of the current session (after signing in again in another tab);
    // true when it changed.
    async function freshToken() {
        try {
            const res = await fetch(location.pathname, { credentials: 'same-origin', headers: { Accept: 'text/html' } });
            if (!res.ok || res.redirected) return false;
            const token = new DOMParser().parseFromString(await res.text(), 'text/html').querySelector('meta[name="csrf-token"]')?.content;
            const meta = $('meta[name="csrf-token"]');
            if (!token || !meta || token === meta.content) return false;
            meta.content = token;
            $$('input[name="csrf_token"]').forEach((i) => { i.value = token; });
            return true;
        } catch {
            return false;
        }
    }

    // busy: the button turns busy while fn runs (site/bausteine/knoepfe.html → Beschäftigt).
    async function busy(button, fn) {
        if (button?.disabled) return undefined;
        button?.setAttribute('aria-busy', 'true');
        if (button) button.disabled = true;
        try {
            return await fn();
        } finally {
            button?.removeAttribute('aria-busy');
            if (button) button.disabled = false;
        }
    }

    // ------------------------------------------------------------------ field errors

    const sprite = () => ($('svg.pk-icon use')?.getAttribute('href') || '/ui/icons.svg').split('#')[0];
    // icon: the markup of a symbol of ui/icons.svg, for HTML built in JS
    const icon = (name) => '<svg class="pk-icon" aria-hidden="true"><use href="' + sprite() + '#' + name + '"/></svg>';
    let errorIDs = 0;

    function clearErrors(form) {
        $$('[data-error]', form).forEach((slot) => { slot.hidden = true; slot.textContent = ''; });
        $$('[aria-invalid="true"]', form).forEach((c) => c.removeAttribute('aria-invalid'));
    }

    // fieldError: the message under the field (site/bausteine/formulare.html); false without a slot
    function fieldError(form, key, msg) {
        const slot = form.querySelector('[data-error="' + CSS.escape(key) + '"]');
        if (!slot) return false;
        slot.id ||= 'dns-error-' + ++errorIDs;
        slot.innerHTML = icon('warn');
        slot.append(' ' + msg);
        slot.hidden = false;
        const control = form.querySelector('[name="' + CSS.escape(key) + '"]:not([disabled])');
        if (control) {
            control.setAttribute('aria-invalid', 'true');
            control.setAttribute('aria-describedby', slot.id);
        }
        return true;
    }

    // fail: field errors of a 422 at their fields (the API's keys, mapped by map), everything
    // else as a message
    function fail(e, form, map = (k) => k) {
        // pk95-ui forgets a dialog's changes on submit; refused, they are still unsaved
        const dialog = form?.closest?.('dialog[open]');
        if (dialog) dialog.dataset.dirty = '1';
        const fields = e?.status === 422 && e.data && typeof e.data === 'object' ? e.data.fields : null;
        if (form && fields && Object.keys(fields).length > 0) {
            const rest = Object.entries(fields).filter(([k, v]) => !fieldError(form, map(k), v)).map(([, v]) => v);
            if (rest.length === 0) return;
            toast('error', rest.join(' '));
            return;
        }
        toast('error', e?.message || 'PK95 DNS antwortet nicht.');
    }

    document.addEventListener('input', (e) => {
        const control = e.target;
        if (!(control instanceof Element) || control.getAttribute('aria-invalid') !== 'true') return;
        const slot = control.form?.querySelector('[data-error="' + CSS.escape(control.name) + '"]');
        if (slot) { slot.hidden = true; control.removeAttribute('aria-invalid'); }
    });

    // ------------------------------------------------------------------ swap and live refresh

    let loading = null;
    let refreshTimer = null;
    const starters = [];

    // swap: loads url and replaces [data-page]; the focused field keeps its focus and caret,
    // sorted tables keep their order, unsaved forms stay as they are.
    async function swap(url) {
        const target = url || location.pathname + location.search;
        loading?.abort();
        const ctl = new AbortController();
        loading = ctl;
        let res;
        try {
            res = await fetch(target, { credentials: 'same-origin', headers: { Accept: 'text/html' }, signal: ctl.signal });
        } catch (e) {
            if (e.name !== 'AbortError') ui().checkConnection();
            scheduleRefresh();
            return;
        } finally {
            if (loading === ctl) loading = null;
        }
        if (res.redirected && new URL(res.url).pathname === '/login') {
            loggedOut();
            return;
        }
        if (res.status >= 500) ui().checkConnection();
        if (!res.ok) { scheduleRefresh(); return; }
        const doc = new DOMParser().parseFromString(await res.text(), 'text/html');
        const next = doc.querySelector('[data-page]');
        const now = document.querySelector('[data-page]');
        if (!next || !now) return;
        const sorted = $$('table[id] th[aria-sort]', now).map((th) => [th.closest('table').id, th.cellIndex, th.getAttribute('aria-sort')]);
        const active = document.activeElement;
        const id = active && now.contains(active) ? active.id : '';
        const sel = id && 'selectionStart' in active ? [active.selectionStart, active.selectionEnd] : null;
        // what was typed during the request stays (the server's page has the value from before)
        const typed = id && active.matches('input:not([type=checkbox]):not([type=radio]), textarea') ? active.value : null;
        const keep = $$('form[data-dirty]', now).map((f) => [formKey(f), f]).filter(([k]) => k);
        document.title = doc.title;
        now.replaceWith(document.adoptNode(next));
        for (const [key, form] of keep) $(key, next)?.replaceWith(form);
        for (const [table, index, dir] of sorted) {
            const th = document.getElementById(table)?.tHead?.rows[0]?.cells[index];
            const button = th?.querySelector('button');
            if (!button || th.getAttribute('aria-sort') === dir) continue;
            button.click();
            if (th.getAttribute('aria-sort') !== dir) button.click();
        }
        if (id) {
            const el = document.getElementById(id);
            if (el) {
                if (typed !== null && el.value !== typed) el.value = typed;
                el.focus();
                if (sel) try { el.setSelectionRange(...sel); } catch { /* not a text field */ }
            }
        }
        startPage();
        scheduleRefresh();
    }

    // pageBusy: a dialog, an open menu, unsaved input, a hidden tab or a focused field: the page
    // is not replaced by itself now.
    function pageBusy() {
        if (document.hidden || document.querySelector('dialog[open], [data-page] details[open]') || unsaved()) return true;
        const a = document.activeElement;
        return !!(a && a.closest('[data-page]') && a.matches('input, select, textarea, .pk-combo *'));
    }

    // scheduleRefresh: every data-refresh seconds of the page (0 or none: never)
    function scheduleRefresh() {
        clearTimeout(refreshTimer);
        const seconds = Number(document.querySelector('[data-page]')?.dataset.refresh || 0);
        if (seconds <= 0) return;
        refreshTimer = setTimeout(() => (pageBusy() ? scheduleRefresh() : swap()), seconds * 1000);
    }

    document.addEventListener('pk-online', () => { if (!pageBusy()) swap(); });
    window.addEventListener('popstate', () => swap());

    // navigate: a filtered address of the same page (filters, paging): into the history, then swap
    function navigate(params, { replace = false } = {}) {
        const u = new URL(location.href);
        for (const [k, v] of Object.entries(params)) {
            if (v === '' || v === null || v === undefined) u.searchParams.delete(k);
            else u.searchParams.set(k, v);
        }
        if (replace) history.replaceState(null, '', u); else history.pushState(null, '', u);
        return swap(u.pathname + u.search);
    }

    // the switchers: one query parameter, then swap (site/bausteine/navigation.html → Umschalter)
    document.addEventListener('pk-change', (e) => {
        const group = e.target.closest?.('[data-range]');
        if (group) navigate({ [group.dataset.range]: e.detail.value });
    });

    // ------------------------------------------------------------------ passkeys (passkeys.go)

    const b64 = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(s.length / 4) * 4, '=')), (c) => c.charCodeAt(0)).buffer;
    const enc = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
    const webauthn = () => window.isSecureContext && typeof window.PublicKeyCredential === 'function';
    const aborted = (e) => ['NotAllowedError', 'AbortError'].includes(e?.name);

    async function createCredential(o) {
        const c = await navigator.credentials.create({ publicKey: { ...o, challenge: b64(o.challenge), user: { ...o.user, id: b64(o.user.id) },
            excludeCredentials: (o.excludeCredentials || []).map((x) => ({ ...x, id: b64(x.id) })) } });
        return { id: c.id, rawId: enc(c.rawId), type: c.type, authenticatorAttachment: c.authenticatorAttachment || undefined,
            clientExtensionResults: c.getClientExtensionResults(),
            response: { attestationObject: enc(c.response.attestationObject), clientDataJSON: enc(c.response.clientDataJSON),
                transports: c.response.getTransports ? c.response.getTransports() : undefined } };
    }

    async function getCredential(o) {
        const allow = (o.allowCredentials || []).map((x) => ({ ...x, id: b64(x.id) }));
        const c = await navigator.credentials.get({ publicKey: { ...o, challenge: b64(o.challenge), allowCredentials: allow.length ? allow : undefined } });
        return { id: c.id, rawId: enc(c.rawId), type: c.type, authenticatorAttachment: c.authenticatorAttachment || undefined,
            clientExtensionResults: c.getClientExtensionResults(),
            response: { authenticatorData: enc(c.response.authenticatorData), clientDataJSON: enc(c.response.clientDataJSON),
                signature: enc(c.response.signature), userHandle: c.response.userHandle ? enc(c.response.userHandle) : undefined } };
    }

    function explain(e, fallback) {
        if (e?.name === 'InvalidStateError') return 'Auf diesem Gerät gibt es schon einen Passkey für dein Konto.';
        if (e instanceof ApiError) {
            if (e.status === 403 && e.message) return e.message;
            if (e.status === 401 || e.status === 403) return 'Die Sitzung ist abgelaufen. Bitte lade die Seite neu.';
            if (e.status === 429) return 'Zu viele Versuche. Bitte warte einen Moment.';
            if (e.status === 422) return e.message || fallback;
            if (e.status === 0) return e.message;
            return 'Die App hat nicht richtig geantwortet. Bitte versuche es noch einmal.';
        }
        return 'Das hat nicht geklappt. Bitte versuche es noch einmal.';
    }

    function showError(el, text) {
        el.textContent = text;
        el.hidden = !text;
    }

    // the login page: "Mit Passkey anmelden" only when the app offers passkeys
    async function passkeyLogin(box) {
        if (box.dataset.ready || !webauthn()) return;
        box.dataset.ready = '1';
        try { await api('/login/passkey/options'); } catch { return; }
        box.hidden = false;
        const err = $('[data-passkey-error]', box);
        $('[data-passkey-signin]', box).addEventListener('click', (e) => busy(e.currentTarget, async () => {
            showError(err, '');
            try {
                const { options } = await api('/login/passkey/options');
                const credential = await getCredential(options);
                const { redirect } = await api('/login/passkey', { method: 'POST', body: { credential, remember: !!$('#remember_me')?.checked } });
                location.assign(redirect || '/');
            } catch (x) {
                if (!aborted(x)) showError(err, explain(x, 'Dieser Passkey gilt hier nicht (mehr). Melde dich mit deinem Passwort an und lege ihn neu an.'));
            }
        }));
    }

    const when = (s) => (s ? new Date(s * 1000).toLocaleString('de-DE', { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit' }) : '');

    // the passkeys page: list, add (after the password when the app asks for it), remove
    function passkeyPage(box) {
        if (box.dataset.ready) return;
        box.dataset.ready = '1';
        const list = $('[data-passkey-list]', box);
        const body = $('[data-passkeys-body]', box);
        const err = $('[data-passkey-error]', box);
        const add = $('[data-passkey-add]', box);
        const confirmForm = $('[data-passkey-confirm]', box);
        const hint = $('[data-passkey-hint]', box);
        let reason = !window.isSecureContext ? 'Passkeys brauchen eine Adresse mit HTTPS. Öffne die App über ihre Domain.'
            : !webauthn() ? 'Dieser Browser unterstützt keine Passkeys.' : '';
        let available = true;
        let pending = null;

        const render = (items) => {
            $('[data-passkeys-loading]', box).hidden = true;
            list.replaceChildren(...items.map((p) => {
                const li = document.createElement('li');
                li.dataset.passkey = p.id;
                li.innerHTML = icon('key') + '<div><b></b><small></small></div>' +
                    '<button type="button" class="pk-iconbtn pk-iconbtn--red" data-pk-tip="Entfernen">' + icon('trash') + '</button>';
                li.querySelector('b').textContent = p.name;
                li.querySelector('small').textContent = [p.authenticator, p.created_at ? 'angelegt ' + when(p.created_at) : '',
                    p.last_used_at ? 'zuletzt benutzt ' + when(p.last_used_at) : 'noch nicht benutzt'].filter(Boolean).join(' · ');
                const button = li.querySelector('button');
                button.setAttribute('aria-label', 'Passkey ' + p.name + ' entfernen');
                button.addEventListener('click', () => remove(p, button));
                return li;
            }));
            list.hidden = items.length === 0;
            body.hidden = false;
            $('[data-passkey-empty]', box).hidden = items.length > 0 || !available || !!reason;
            hint.hidden = !reason;
            hint.firstElementChild.textContent = reason;
            add.hidden = !available || !!reason || !!pending;
        };
        const load = async () => {
            try {
                render(await api('/account/passkeys'));
            } catch (e) {
                if (e instanceof ApiError && e.status === 404) {
                    available = false;
                    reason = e.message || 'Passkeys sind hier nicht eingerichtet: Die App braucht dafür ihre Adresse mit HTTPS (PK95_UI_URL).';
                } else showError(err, explain(e, ''));
                render([]);
            }
        };
        const run = async (fn, button) => busy(button, async () => {
            showError(err, '');
            try {
                const text = await fn();
                await load();
                toast('success', text);
            } catch (e) {
                if (e instanceof ApiError && e.status === 423) {
                    pending = fn;
                    add.hidden = true;
                    confirmForm.hidden = false;
                    confirmForm.elements.password.focus();
                } else if (!aborted(e)) showError(err, explain(e, 'Der Passkey ließ sich nicht anlegen. Bitte versuche es noch einmal.'));
            }
        });
        const remove = async (p, button) => {
            const yes = await ui().confirm({ title: 'Passkey „' + p.name + '“ entfernen?', button: 'Entfernen',
                text: 'Mit „' + p.name + '“ kannst du dich danach nicht mehr anmelden. Den Eintrag auf deinem Gerät löschst du dort selbst.' });
            if (yes) run(async () => { await api('/account/passkeys/' + encodeURIComponent(p.id), { method: 'DELETE' }); return 'Passkey entfernt.'; }, button);
        };
        add.addEventListener('submit', (e) => {
            e.preventDefault();
            const name = add.elements.name.value.trim();
            if (name === '') { showError(err, 'Bitte gib dem Passkey einen Namen.'); return; }
            run(async () => {
                const { options } = await api('/account/passkeys/options');
                const credential = await createCredential(options);
                await api('/account/passkeys', { method: 'POST', body: { name, credential } });
                add.reset();
                return 'Passkey hinzugefügt. Du kannst dich ab jetzt damit anmelden.';
            }, e.submitter);
        });
        const closeConfirm = () => {
            confirmForm.reset();
            confirmForm.hidden = true;
            pending = null;
            add.hidden = !available || !!reason;
        };
        confirmForm.addEventListener('submit', (e) => {
            e.preventDefault();
            busy(e.submitter, async () => {
                showError(err, '');
                try {
                    await api('/account/confirm', { method: 'POST', body: { password: confirmForm.elements.password.value } });
                } catch (x) { showError(err, explain(x, 'Das Passwort ist falsch.')); return; }
                const fn = pending;
                closeConfirm();
                await run(fn, null);
            });
        });
        $('[data-passkey-cancel]', box).addEventListener('click', () => { closeConfirm(); showError(err, ''); });
        load();
    }

    // ------------------------------------------------------------------ start

    function startPage() {
        $$('[data-passkey-login]').forEach(passkeyLogin);
        $$('[data-passkeys]').forEach(passkeyPage);
        for (const fn of starters) fn();
    }

    // What the page scripts use. onStart: fn runs when the page is there and after every swap.
    window.dns = {
        $, $$, api, ApiError, busy, fail, fieldError, clearErrors, saved, unsaved, swap, navigate, toast, icon,
        confirm: (o) => ui().confirm(o),
        onStart(fn) { starters.push(fn); if (started) fn(); },
    };

    let started = false;
    document.addEventListener('DOMContentLoaded', () => {
        started = true;
        startPage();
        scheduleRefresh();
    });
})();
