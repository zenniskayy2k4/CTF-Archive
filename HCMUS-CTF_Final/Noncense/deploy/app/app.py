from flask import Flask, request, render_template, redirect, url_for, abort, request, g
import os, re, requests, random, string

app = Flask(__name__)
app.secret_key = os.urandom(64)

def gen_nonce(length=32):
    return ''.join(random.choices(string.ascii_letters + string.digits, k=length))

def gen_script_id(length=10):
    return gen_nonce(length)

scripts = {}

@app.before_request
def set_nonce():
    nonce = request.cookies.get('nonce')

    if not nonce:
        nonce = gen_nonce()
        g.set_cookie_nonce = nonce
    g.nonce = nonce

@app.route('/')
def index():
    return redirect(url_for('script'))

@app.route('/script', methods=['GET', 'POST'])
def script():
    if request.method == 'POST':
        script = request.form.get('script', '')
        script_id = gen_script_id()
        scripts[script_id] = script
        return redirect(url_for('sandbox', script_id=script_id))
    return render_template('script.html', nonce=g.nonce)

@app.route('/script/<script_id>', methods=['GET'])
def sandbox(script_id):
    script = scripts.get(script_id)
    if not script:
        abort(404, 'Script not found')
    return render_template('sandbox.html', script=script, nonce=g.nonce)

@app.route('/report', methods=['GET', 'POST'])
def report():
    if request.method == 'POST':
        script_id = request.form.get('script_id', '')

        if script_id and not re.fullmatch(r'[A-Za-z0-9]{10}', script_id):
            return render_template('report.html', submitted=False, nonce=g.nonce)

        resp = requests.post(f'http://user:31337/visit/{script_id}')
        
        if resp.ok:
            return render_template('report.html', submitted=True, nonce=g.nonce)
    return render_template('report.html', submitted=False, nonce=g.nonce)

@app.after_request
def set_csp(response):
    nonce = getattr(g, 'nonce', None)

    if nonce and not re.fullmatch(r'[A-Za-z0-9]{32}', nonce):
        nonce = gen_nonce()
        response.set_cookie('nonce', nonce, httponly=True, samesite='Lax')
    if hasattr(g, 'set_cookie_nonce'):
        response.set_cookie('nonce', g.set_cookie_nonce, httponly=True, samesite='Lax')
        del g.set_cookie_nonce

    csp = (
        "default-src 'none'; "
        f"script-src 'nonce-{nonce}'; "
        f"style-src 'nonce-{nonce}'; "
        "img-src 'self' data:; "
        "font-src 'none'; "
        "connect-src 'none'; "
        "frame-ancestors 'none'; "
        "base-uri 'none'; "
        "form-action 'self';"
    )

    response.headers['Content-Security-Policy'] = csp
    response.headers['Referrer-Policy'] = 'no-referrer'
    response.headers['X-Frame-Options'] = 'DENY'
    return response

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8001)