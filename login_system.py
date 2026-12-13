from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import parse_qs
import sqlite3
import hashlib
import secrets
import html

DB = "users.db"
sessions = {}

def setup():
    con = sqlite3.connect(DB)
    con.execute("""
        CREATE TABLE IF NOT EXISTS users(
            username TEXT PRIMARY KEY,
            password TEXT NOT NULL,
            salt TEXT NOT NULL
        )
    """)
    con.commit()
    con.close()

def hash_password(password, salt):
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        bytes.fromhex(salt),
        200000
    ).hex()

def page(message="", logged=False, username=""):
    if logged:
        content = f"""
        <h2>Welcome, {html.escape(username)}!</h2>
        <p>You are successfully logged in.</p>
        <a href="/logout">Logout</a>
        """
    else:
        content = f"""
        <h2>Secure Login System</h2>
        <p>{html.escape(message)}</p>

        <form method="POST" action="/register">
            <h3>Create Account</h3>
            <input name="username" placeholder="Username" required>
            <input type="password" name="password"
                   placeholder="Password (8+ characters)" required>
            <button>Create Account</button>
        </form>

        <form method="POST" action="/login">
            <h3>Login</h3>
            <input name="username" placeholder="Username" required>
            <input type="password" name="password"
                   placeholder="Password" required>
            <button>Login</button>
        </form>
        """

    return f"""
    <!DOCTYPE html>
    <html>
    <head>
    <title>Secure Login System</title>
    <style>
    body {{
        font-family: Arial;
        background: linear-gradient(120deg,#dbeafe,#e9d5ff);
        display:flex;
        justify-content:center;
        align-items:center;
        min-height:100vh;
        margin:0;
    }}
    .box {{
        background:white;
        padding:30px;
        width:340px;
        border-radius:15px;
        text-align:center;
        box-shadow:0 5px 20px #aaa;
    }}
    input {{
        width:90%;
        padding:12px;
        margin:8px;
        border:1px solid #ccc;
        border-radius:7px;
    }}
    button {{
        width:97%;
        padding:12px;
        background:#315be8;
        color:white;
        border:0;
        border-radius:7px;
        cursor:pointer;
    }}
    h2 {{color:#263b80;}}
    a {{color:#315be8;}}
    </style>
    </head>
    <body>
    <div class="box">
    {content}
    </div>
    </body>
    </html>
    """

class LoginSystem(BaseHTTPRequestHandler):

    def respond(self, content, cookie=None):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; style-src 'unsafe-inline'")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(content.encode())

    def do_GET(self):
        if self.path == "/logout":
            token = self.get_token()
            sessions.pop(token, None)
            self.respond(
                page("Logged out successfully."),
                "session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
            )
            return

        token = self.get_token()
        if token in sessions:
            self.respond(page(
                logged=True,
                username=sessions[token]
            ))
        else:
            self.respond(page("Welcome! Register or Login."))

    def get_token(self):
        cookie = self.headers.get("Cookie", "")
        for item in cookie.split(";"):
            if item.strip().startswith("session="):
                return item.strip().split("=", 1)[1]
        return ""

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        if length > 4096:
            self.send_error(413)
            return

        data = self.rfile.read(length).decode()
        form = parse_qs(data)
        username = form.get("username", [""])[0].strip()
        password = form.get("password", [""])[0]

        if not username or len(username) > 30:
            self.respond(page("Enter a valid username."))
            return

        con = sqlite3.connect(DB)
        cursor = con.cursor()

        if self.path == "/register":
            if len(password) < 8 or len(password) > 128:
                message = "Password must be 8-128 characters."
            else:
                salt = secrets.token_bytes(16).hex()
                hashed = hash_password(password, salt)
                try:
                    cursor.execute(
                        "INSERT INTO users VALUES(?,?,?)",
                        (username, hashed, salt)
                    )
                    con.commit()
                    message = "Registration successful! Please login."
                except sqlite3.IntegrityError:
                    message = "Username already exists."

            con.close()
            self.respond(page(message))
            return

        if self.path == "/login":
            cursor.execute(
                "SELECT password, salt FROM users WHERE username=?",
                (username,)
            )
            user = cursor.fetchone()
            con.close()

            if user and secrets.compare_digest(
                user[0], hash_password(password, user[1])
            ):
                token = secrets.token_urlsafe(32)
                sessions[token] = username
                self.respond(
                    page(logged=True, username=username),
                    f"session={token}; HttpOnly; SameSite=Strict; Path=/"
                )
            else:
                self.respond(page("Invalid username or password."))
            return

        con.close()
        self.send_error(404)


setup()

server = HTTPServer(("127.0.0.1", 8000), LoginSystem)

print("Secure Login System Started!")
print("Open http://127.0.0.1:8000")

server.serve_forever()