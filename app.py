from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import parse_qs
import re

class PasswordAnalyzer(BaseHTTPRequestHandler):

    def do_GET(self):
        self.show_page()

    def do_POST(self):
        length = int(self.headers.get('Content-Length', 0))
        data = self.rfile.read(length).decode()
        password = parse_qs(data).get('password', [''])[0]

        score = 0

        if len(password) >= 8:
            score += 1
        if re.search(r'[A-Z]', password):
            score += 1
        if re.search(r'[a-z]', password):
            score += 1
        if re.search(r'[0-9]', password):
            score += 1
        if re.search(r'[^A-Za-z0-9]', password):
            score += 1

        if score <= 2:
            result = "WEAK"
            color = "red"
        elif score <= 4:
            result = "MEDIUM"
            color = "orange"
        else:
            result = "STRONG"
            color = "green"

        self.show_page(result, color)

    def show_page(self, result="", color=""):
        html = f"""
        <!DOCTYPE html>
        <html>
        <head>
        <title>Password Strength Analyzer</title>
        <style>
        body {{
            font-family: Arial;
            background: linear-gradient(120deg,#dbeafe,#e9d5ff);
            display:flex;
            justify-content:center;
            align-items:center;
            height:100vh;
            margin:0;
        }}
        .box {{
            background:white;
            padding:35px;
            width:350px;
            border-radius:15px;
            text-align:center;
            box-shadow:0 5px 20px #aaa;
        }}
        h1 {{ color:#263b80; }}
        input {{
            padding:13px;
            width:90%;
            margin:15px 0;
            border:1px solid #ccc;
            border-radius:8px;
        }}
        button {{
            padding:13px;
            width:100%;
            background:#315be8;
            color:white;
            border:none;
            border-radius:8px;
            cursor:pointer;
        }}
        .result {{
            color:{color};
            font-size:22px;
            font-weight:bold;
            margin-top:20px;
        }}
        </style>
        </head>
        <body>
        <div class="box">
            <h1>Password Strength Analyzer</h1>
            <p>Check your password strength</p>
            <form method="POST">
                <input type="password" name="password"
                placeholder="Enter password" required>
                <button type="submit">Check Strength</button>
            </form>
            <div class="result">{result}</div>
            <p>Use 8+ characters, uppercase, lowercase,
            numbers and special symbols.</p>
        </div>
        </body>
        </html>
        """

        self.send_response(200)
        self.send_header("Content-type", "text/html")
        self.end_headers()
        self.wfile.write(html.encode())

server = HTTPServer(("127.0.0.1", 8000), PasswordAnalyzer)
print("Server running at http://127.0.0.1:8000")
server.serve_forever()