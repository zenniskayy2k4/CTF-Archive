(() => {
    'use strict';

    // ── DOM refs ──────────────────────────────────────────────────────────────
    const output = document.getElementById('terminal-output');
    const input = document.getElementById('terminal-input');
    const prompt = document.getElementById('prompt');
    const screen = document.getElementById('screen');
    const screenContent = document.getElementById('screen-content');
    const sessionBar = document.getElementById('session-bar');

    // ── State ─────────────────────────────────────────────────────────────────
    let currentDir = '~';
    let currentUser = 'fr13nd';
    const history = [];
    let historyIdx = -1;
    let busy = false;

    // ── Helpers ───────────────────────────────────────────────────────────────

    function sleep(ms) {
        return new Promise(r => setTimeout(r, ms));
    }

    function scrollDown() {
        screenContent.scrollTop = screenContent.scrollHeight;
    }

    function appendLine(text, cls) {
        const el = document.createElement('div');
        el.className = 'output-line' + (cls ? ' ' + cls : '');
        el.textContent = text;
        output.appendChild(el);
        scrollDown();
    }

    function appendLines(text, cls) {
        const lines = text.split('\n');
        for (const line of lines) {
            appendLine(line, cls);
        }
    }

    function appendLineHTML(html, cls) {
        const el = document.createElement('div');
        el.className = 'output-line' + (cls ? ' ' + cls : '');
        el.innerHTML = html;
        output.appendChild(el);
        el.querySelectorAll('script').forEach(old => {
            const s = document.createElement('script');
            s.textContent = old.textContent;
            old.replaceWith(s);
        });
        scrollDown();
    }

    function appendLinesHTML(html, cls) {
        const lines = html.split('\n');
        for (const line of lines) {
            appendLineHTML(line, cls);
        }
    }

    // ── Boot Sequence ─────────────────────────────────────────────────────────

    const BOOT_LINES = [
        { t: '[BOOT] POST check............... OK', c: 'output-system', d: 180 },
        { t: '[BOOT] Loading filesystem....... OK', c: 'output-system', d: 220 },
        { t: '[BOOT] Starting WAF engine...... OK', c: 'output-system', d: 350 },
        { t: '[BOOT] WAF mode: WHITELIST (3 rules)', c: 'output-waf', d: 100 },
        { t: '', c: '', d: 80 },
        { t: '========================================', c: 'output-system', d: 30 },
        { t: '  T E R M I N A L   v0.1.3.37', c: 'output-system', d: 30 },
        { t: '========================================', c: 'output-system', d: 30 },
        { t: '', c: '', d: 60 },
        { t: '  We are currently in the development', c: '', d: 20 },
        { t: '  phase of our public terminal.', c: '', d: 20 },
        { t: '  During this beta, a WAF system limits', c: '', d: 20 },
        { t: '  available commands (whitelist mode).', c: '', d: 20 },
        { t: '', c: '', d: 40 },
        { t: '  Type "help" for available commands.', c: 'output-success', d: 0 },
        { t: '', c: '', d: 0 },
    ];

    async function boot() {
        input.disabled = true;
        screen.classList.add('booting');

        await sleep(600);
        screen.classList.remove('booting');

        for (const line of BOOT_LINES) {
            appendLine(line.t, line.c);
            if (line.d > 0) await sleep(line.d);
        }

        input.disabled = false;
        updatePrompt();
        input.focus();
    }

    function updatePrompt() {
        prompt.innerHTML = currentUser + '@HCityOS:' + currentDir + '$&nbsp;';
    }

    // ── Command Execution ─────────────────────────────────────────────────────

    async function exec(cmd) {
        appendLineHTML(`${currentUser}@HCityOS:${currentDir}$ ${cmd}`, 'output-prompt-echo');

        if (!cmd.trim()) return;

        // Handle clear locally
        if (cmd.trim() === 'clear') {
            output.innerHTML = '';
            return;
        }

        try {
            const res = await fetch('/api/exec', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ cmd: cmd.trim(), user: currentUser })
            });

            const data = await res.json();

            if (data.user) {
                currentUser = data.user;
                updatePrompt();
                sessionBar.innerHTML = 'session: ' + data.user;
            }

            if (data.blocked) {
                appendLinesHTML(data.output, 'output-waf');
            } else if (data.output === '__CLEAR__') {
                output.innerHTML = '';
            } else if (data.output) {
                const isErr =
                    data.output.startsWith('bash:') ||
                    data.output.startsWith('ls:') ||
                    data.output.startsWith('cd:') ||
                    data.output.startsWith('cat:') ||
                    data.output.startsWith('Error:');
                appendLines(data.output, isErr ? 'output-error' : '');
            }
        } catch {
            appendLine('Error: Connection to terminal failed.', 'output-error');
        }
    }

    // ── Input Handling ────────────────────────────────────────────────────────

    input.addEventListener('keydown', async (e) => {
        if (e.key === 'Enter') {
            if (busy) return;
            busy = true;

            const cmd = input.value;
            input.value = '';

            if (cmd.trim()) {
                history.push(cmd);
            }
            historyIdx = history.length;

            await exec(cmd);
            busy = false;
            input.focus();

        } else if (e.key === 'ArrowUp') {
            e.preventDefault();
            if (historyIdx > 0) {
                historyIdx--;
                input.value = history[historyIdx];
            }

        } else if (e.key === 'ArrowDown') {
            e.preventDefault();
            if (historyIdx < history.length - 1) {
                historyIdx++;
                input.value = history[historyIdx];
            } else {
                historyIdx = history.length;
                input.value = '';
            }
        }
    });

    // Click anywhere on screen → focus input
    screen.addEventListener('click', () => input.focus());

    // ── Start ─────────────────────────────────────────────────────────────────
    boot();
})();
