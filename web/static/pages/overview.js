// Übersicht: pause and switch on the protection (POST /api/protection), then reload the page part.
// The page comes from the server (page_overview.go) and refreshes itself every 10 s (data-refresh);
// what the reader opened stays open across a refresh: the pause menu and the chart's table.
(() => {
    'use strict';
    const { $, api, busy, fail, swap, toast, onStart } = window.dns;

    let menuOpen = false;
    let tableOpen = false;

    async function protection(button, body, done) {
        await busy(button, async () => {
            try {
                await api('/api/protection', { method: 'POST', body });
                menuOpen = false;
                toast('success', done);
                swap();
            } catch (e) { fail(e); }
        });
    }

    document.addEventListener('click', (e) => {
        const hit = (sel) => e.target.closest?.(sel);
        let el;
        if ((el = hit('[data-pause]'))) {
            const minutes = Number(el.dataset.pause);
            const label = el.textContent.trim();
            protection($('[data-pause-menu] summary'), { enabled: false, minutes },
                minutes === 0 ? 'Schutz ist ausgeschaltet.' : 'Schutz pausiert für ' + label + '.');
        } else if ((el = hit('[data-protection-on]'))) {
            protection(el, { enabled: true }, 'Schutz ist eingeschaltet.');
        }
    });

    // the period: the figures come later, the switcher says so until they are there
    document.addEventListener('pk-change', (e) => {
        const group = e.target.closest?.('[data-page] [data-range]');
        if (!group || group.querySelector('.pk-spinner')) return;
        group.setAttribute('aria-busy', 'true');
        const spin = document.createElement('span');
        spin.className = 'pk-spinner';
        spin.setAttribute('role', 'status');
        spin.setAttribute('aria-label', 'Wird geladen');
        group.after(spin);
    });

    document.addEventListener('toggle', (e) => {
        if (e.target.matches?.('[data-pause-menu]')) menuOpen = e.target.open;
        else if (e.target.matches?.('[data-history] .pk-chart details')) tableOpen = e.target.open;
    }, true);

    onStart(() => {
        const menu = $('[data-pause-menu]');
        if (menu && menuOpen && !menu.open) menu.open = true;
        if (!menu) menuOpen = false;
        // pk95-ui.js builds the chart when the new part arrives
        requestAnimationFrame(() => {
            const table = $('[data-history] .pk-chart details');
            if (table && tableOpen) table.open = true;
        });
    });
})();
