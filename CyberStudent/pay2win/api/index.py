from flask import Flask, render_template, request

app = Flask(__name__, template_folder="../templates")

def validate_license_key(key):
    if len(key) == 16 and key.startswith("csd-"):
        checksum = sum([ord(c) for c in key[4:]]) % 256
        if checksum == 42:
            return True
    return False

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/validate', methods=['POST'])
def validate():
    license_key = request.form.get('license_key')
    if validate_license_key(license_key):
        return "<h1>Flag: csd{1_L0V3_Y0u_90DD3r32d_<3}</h1>"
    else:
        return "<h1>Invalid license key! Try again.</h1>"

if __name__ == "__main__":
    app.run(debug=True)
