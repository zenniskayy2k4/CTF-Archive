// solve.js
const crypto = require('crypto');
const https = require('https');
const http = require('http');

const BASE = 'http://46.225.117.62:30007'; // đổi nếu cần
const GAME_SEED = 'WHAT_HAPPENS_IN_M3DIA_STAYS_IN_M3DIA';

// ── Copy y chang từ server.js ─────────────────────────────────
function getCorrectMove(userId, numberOfPlays) {
    const input = `${userId}:${numberOfPlays}:${GAME_SEED}`;
    const hash = crypto.createHmac('sha256', GAME_SEED).update(input).digest('hex');
    const lastChar = parseInt(hash.slice(-1), 16);
    return (lastChar % 2 === 0) ? 'cross' : 'wait';
}

// ── HTTP helper ───────────────────────────────────────────────
function request(method, path, body, cookies) {
    return new Promise((resolve, reject) => {
        const url = new URL(BASE + path);
        const postData = body ? JSON.stringify(body) : null;
        const isForm = path.includes('/login') || path.includes('/register');
        const formData = isForm && body ? 
            Object.entries(body).map(([k,v]) => `${k}=${encodeURIComponent(v)}`).join('&') : null;

        const options = {
            hostname: url.hostname,
            port: url.port || 80,
            path: url.pathname,
            method,
            headers: {
                'Content-Type': isForm ? 'application/x-www-form-urlencoded' : 'application/json',
                ...(cookies ? { 'Cookie': cookies } : {}),
                ...(formData ? { 'Content-Length': Buffer.byteLength(formData) } :
                   postData ? { 'Content-Length': Buffer.byteLength(postData) } : {})
            }
        };

        const req = http.request(options, (res) => {
            let data = '';
            res.on('data', chunk => data += chunk);
            res.on('end', () => {
                resolve({ 
                    status: res.statusCode, 
                    headers: res.headers, 
                    body: data,
                    cookies: res.headers['set-cookie']
                });
            });
        });
        req.on('error', reject);
        if (formData) req.write(formData);
        else if (postData) req.write(postData);
        req.end();
    });
}

function extractCookie(setCookieArr, name) {
    if (!setCookieArr) return null;
    for (const c of setCookieArr) {
        const match = c.match(new RegExp(`^${name}=([^;]+)`));
        if (match) return match[1];
    }
    return null;
}

async function solve() {
    // 1. Register fresh account
    const username = `solver_${Math.random().toString(36).slice(2, 10)}`;
    const password = 'password123';
    
    const reg = await request('POST', '/api/register', null, null);
    // Use form data
    const regRes = await new Promise((resolve, reject) => {
        const formData = `username=${username}&password=${password}`;
        const options = {
            hostname: '46.225.117.62', port: 30007, path: '/api/register', method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded', 
                       'Content-Length': Buffer.byteLength(formData) }
        };
        const req = http.request(options, res => {
            let d = ''; res.on('data', c => d += c);
            res.on('end', () => resolve({ status: res.statusCode, headers: res.headers }));
        });
        req.on('error', reject);
        req.write(formData); req.end();
    });
    console.log(`[+] Register: ${regRes.status} | user: ${username}`);

    // 2. Login → get token cookie
    const loginRes = await new Promise((resolve, reject) => {
        const formData = `username=${username}&password=${password}`;
        const options = {
            hostname: '46.225.117.62', port: 30007, path: '/api/login', method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded',
                       'Content-Length': Buffer.byteLength(formData) }
        };
        const req = http.request(options, res => {
            let d = ''; res.on('data', c => d += c);
            res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: d }));
        });
        req.on('error', reject);
        req.write(formData); req.end();
    });
    
    const tokenCookie = extractCookie(loginRes.headers['set-cookie'], 'token');
    if (!tokenCookie) { console.log('[!] Login failed!'); return; }
    console.log(`[+] Login OK`);

    // 3. Decode userId từ JWT (không cần secret, chỉ decode payload)
    const payload = JSON.parse(Buffer.from(tokenCookie.split('.')[1], 'base64').toString());
    const userId = payload.id;
    console.log(`[+] userId = ${userId}`);

    // 4. Verify GAME_SEED với 1 play thử
    const testMove = getCorrectMove(userId, 0);
    console.log(`[+] Predicted plays=0: ${testMove}`);
    
    const testRes = await new Promise((resolve, reject) => {
        const body = JSON.stringify({ action: testMove });
        const options = {
            hostname: '46.225.117.62', port: 30007, path: '/api/play', method: 'POST',
            headers: { 'Content-Type': 'application/json', 
                       'Content-Length': Buffer.byteLength(body),
                       'Cookie': `token=${tokenCookie}` }
        };
        const req = http.request(options, res => {
            let d = ''; res.on('data', c => d += c);
            res.on('end', () => resolve(JSON.parse(d)));
        });
        req.on('error', reject);
        req.write(body); req.end();
    });

    if (testRes.status !== 'safe') {
        console.log('[!] GAME_SEED SAI! Server dùng seed khác.');
        console.log('    → Cần tìm cách khác. Thử brute-force bằng hint oracle.');
        return;
    }
    console.log(`[+] GAME_SEED verified! ✓\n`);

    // 5. Auto-play
    let score = testRes.gained;
    let plays = 1;

    console.log(`${'─'.repeat(45)}`);
    console.log(`${'Play'.padStart(5)} | ${'Action'.padEnd(6)} | ${'Pts'.padStart(3)} | Score`);
    console.log(`${'─'.repeat(45)}`);
    console.log(`${'0'.padStart(5)} | ${testMove.padEnd(6)} | ${String(testRes.gained).padStart(3)} | ${score}`);

    while (score < 777) {
        const action = getCorrectMove(userId, plays);
        
        const res = await new Promise((resolve, reject) => {
            const body = JSON.stringify({ action });
            const options = {
                hostname: '46.225.117.62', port: 30007, path: '/api/play', method: 'POST',
                headers: { 'Content-Type': 'application/json',
                           'Content-Length': Buffer.byteLength(body),
                           'Cookie': `token=${tokenCookie}` }
            };
            const req = http.request(options, res => {
                let d = ''; res.on('data', c => d += c);
                res.on('end', () => resolve(JSON.parse(d)));
            });
            req.on('error', reject);
            req.write(body); req.end();
        });

        if (res.status === 'safe') {
            score += res.gained;
            console.log(`${String(plays).padStart(5)} | ${action.padEnd(6)} | ${String(res.gained).padStart(3)} | ${score}`);
        } else {
            console.log(`${String(plays).padStart(5)} | ${action.padEnd(6)} |  !! | RESET ← SEED MISMATCH`);
            console.log('\n[!] Unexpected fail — GAME_SEED trên server KHÁC docker-compose!');
            break;
        }
        plays++;
    }

    // 6. Get flag
    const meRes = await new Promise((resolve, reject) => {
        const options = {
            hostname: '46.225.117.62', port: 30007, path: '/api/me', method: 'GET',
            headers: { 'Cookie': `token=${tokenCookie}` }
        };
        const req = http.request(options, res => {
            let d = ''; res.on('data', c => d += c);
            res.on('end', () => resolve(JSON.parse(d)));
        });
        req.on('error', reject);
        req.end();
    });

    if (meRes.flag) {
        console.log(`\n${'='.repeat(50)}`);
        console.log(`🎉 FLAG: ${meRes.flag}`);
        console.log(`${'='.repeat(50)}`);
    } else {
        console.log(`\n[~] Score: ${meRes.score}/777 — GAME_SEED không khớp server thật`);
    }
}

solve().catch(console.error);