import ssl
from http.server import HTTPServer, BaseHTTPRequestHandler

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        print(f"FLAG CAUGHT: {self.path}")
        self.send_response(200)
        self.end_headers()

httpd = HTTPServer(('0.0.0.0', 443), Handler)
httpd.socket = ssl.wrap_socket(httpd.socket, certfile='./cert.pem', keyfile='./key.pem', server_side=True)
print("Listening on 443...")
httpd.serve_forever()