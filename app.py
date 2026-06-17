"""
漂流瓶海岸 - Flask 后端
"""
import os
import re
import sqlite3
import random
import hashlib
import secrets
from datetime import datetime
from functools import wraps

from flask import (
    Flask, request, render_template, jsonify, session,
    redirect, url_for, flash, abort,
)

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("DRIFT_SECRET", "drift-bottle-coast-2026")
app.config["JSON_AS_ASCII"] = False
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024  # 2MB 上限

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "guestbook.db")

# ============== 工具函数 ==============

USERNAME_RE = re.compile(r"^[A-Za-z0-9_\-]{3,20}$")
NICKNAME_RE = re.compile(r"^.{1,20}$", re.DOTALL)
MESSAGE_RE = re.compile(r"^.{1,500}$", re.DOTALL)
LOCATION_RE = re.compile(r"^.{0,30}$", re.DOTALL)


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    """初始化数据库，幂等。"""
    conn = get_db()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            username      TEXT    NOT NULL UNIQUE,
            nickname      TEXT    NOT NULL,
            password_hash TEXT    NOT NULL,
            password_salt TEXT    NOT NULL,
            created_at    TEXT    NOT NULL
        );

        CREATE TABLE IF NOT EXISTS messages (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id    INTEGER REFERENCES users(id) ON DELETE SET NULL,
            name       TEXT    NOT NULL,
            contact    TEXT    NOT NULL DEFAULT '',
            location   TEXT    NOT NULL DEFAULT '',
            message    TEXT    NOT NULL,
            created_at TEXT    NOT NULL,
            edited_at  TEXT
        );
    """)
    # 兼容老库（messages 表无 user_id 列时补上）
    cols = [r[1] for r in conn.execute("PRAGMA table_info(messages)").fetchall()]
    if "user_id" not in cols:
        conn.execute("ALTER TABLE messages ADD COLUMN user_id INTEGER REFERENCES users(id) ON DELETE SET NULL")
    conn.commit()
    conn.close()


def hash_password(password: str, salt: str | None = None) -> tuple[str, str]:
    """SHA-256 + salt；纯 stdlib，避免依赖 werkzeug。"""
    if salt is None:
        salt = secrets.token_hex(16)
    h = hashlib.sha256()
    h.update(salt.encode("utf-8"))
    h.update(password.encode("utf-8"))
    # 双重哈希，慢一点防爆破
    for _ in range(3):
        h = hashlib.sha256(h.hexdigest().encode("utf-8"))
    return h.hexdigest(), salt


def verify_password(password: str, password_hash: str, salt: str) -> bool:
    return hash_password(password, salt)[0] == password_hash


# ============== 上下文注入 ==============

@app.context_processor
def inject_user():
    """让所有模板都能拿到 current_user / is_logged_in。"""
    user = None
    uid = session.get("user_id")
    if uid is not None:
        conn = get_db()
        row = conn.execute(
            "SELECT id, username, nickname FROM users WHERE id = ?", (uid,)
        ).fetchone()
        conn.close()
        if row:
            user = dict(row)
    return dict(current_user=user, is_logged_in=user is not None)


def login_required_api(f):
    """JSON 接口用：未登录返 401 + need_login。"""
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return jsonify(ok=False, need_login=True, error="请先登录"), 401
        return f(*args, **kwargs)
    return wrapper


def login_required_page(f):
    """页面用：未登录跳 /login。"""
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            flash("请先登录后再操作", "error")
            return redirect(url_for("login", next=request.path))
        return f(*args, **kwargs)
    return wrapper


# ============== 路由 ==============

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        nickname = request.form.get("nickname", "").strip()
        password = request.form.get("password", "")
        password2 = request.form.get("password2", "")

        if not USERNAME_RE.match(username):
            flash("账号需 3-20 位英文/数字/下划线/连字符", "error")
        elif not NICKNAME_RE.match(nickname):
            flash("昵称 1-20 个字符", "error")
        elif len(password) < 6 or len(password) > 64:
            flash("密码需 6-64 位", "error")
        elif password != password2:
            flash("两次输入的密码不一致", "error")
        else:
            conn = get_db()
            existing = conn.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone()
            if existing:
                conn.close()
                flash("该账号已被占用，换一个试试", "error")
            else:
                ph, salt = hash_password(password)
                cur = conn.execute(
                    "INSERT INTO users (username, nickname, password_hash, password_salt, created_at) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (username, nickname, ph, salt, datetime.now().isoformat(timespec="seconds")),
                )
                conn.commit()
                new_id = cur.lastrowid
                conn.close()
                session.clear()
                session["user_id"] = new_id
                flash("注册成功，欢迎来到漂流瓶海岸", "success")
                return redirect(url_for("index"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    next_url = request.args.get("next") or request.form.get("next") or url_for("index")
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if not username or not password:
            flash("请输入账号和密码", "error")
        else:
            conn = get_db()
            row = conn.execute(
                "SELECT id, password_hash, password_salt FROM users WHERE username = ?",
                (username,),
            ).fetchone()
            conn.close()
            if not row or not verify_password(password, row["password_hash"], row["password_salt"]):
                flash("账号或密码错误", "error")
            else:
                session.clear()
                session["user_id"] = row["id"]
                flash("欢迎回来", "success")
                return redirect(next_url)
    return render_template("login.html", next_url=next_url)


@app.route("/logout", methods=["GET", "POST"])
def logout():
    session.clear()
    flash("已退出登录", "success")
    return redirect(url_for("index"))


@app.route("/post", methods=["POST"])
@login_required_api
def post_message():
    """投递漂流瓶。name 强制取 session 里的 nickname。"""
    nickname = session.get("nickname")
    if not nickname:
        # 从 DB 取（覆盖 context_processor 不在 api 路径生效的情况）
        conn = get_db()
        row = conn.execute("SELECT nickname FROM users WHERE id = ?", (session["user_id"],)).fetchone()
        conn.close()
        if not row:
            return jsonify(ok=False, need_login=True, error="账号不存在"), 401
        nickname = row["nickname"]

    contact = (request.form.get("contact") or "").strip()[:50]
    location = (request.form.get("location") or "").strip()[:30]
    message = (request.form.get("message") or "").strip()
    if not message:
        return jsonify(ok=False, error="请填写瓶中信内容"), 400
    if len(message) > 500:
        return jsonify(ok=False, error="瓶中信不能超过 500 字"), 400

    conn = get_db()
    cur = conn.execute(
        "INSERT INTO messages (user_id, name, contact, location, message, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (session["user_id"], nickname, contact, location, message,
         datetime.now().isoformat(timespec="seconds")),
    )
    conn.commit()
    new_id = cur.lastrowid
    conn.close()
    return jsonify(ok=True, id=new_id, name=nickname)


@app.route("/random")
def random_pick():
    """捡起一个漂流瓶。可选 ?location=xxx 限定地区。排除自己投的（用户视角：捡别人的）。"""
    location = (request.args.get("location") or "").strip()
    my_uid = session.get("user_id")
    conn = get_db()
    if location:
        rows = conn.execute(
            "SELECT id, name, contact, location, message, created_at, edited_at "
            "FROM messages "
            "WHERE location LIKE ? AND (user_id IS NULL OR user_id != ?) "
            "ORDER BY RANDOM() LIMIT 1",
            (f"%{location}%", my_uid),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT id, name, contact, location, message, created_at, edited_at "
            "FROM messages "
            "WHERE user_id IS NULL OR user_id != ? "
            "ORDER BY RANDOM() LIMIT 1",
            (my_uid,),
        ).fetchall()
    conn.close()
    if not rows:
        return jsonify(ok=False, error="海面上一片寂静，暂无可拾起的漂流瓶"), 404
    msg = dict(rows[0])
    return jsonify(ok=True, message=msg)


@app.route("/history")
@login_required_api
def history():
    """当前账号投过的漂流瓶。仅靠 session 验身份，不再接受 ?name= 兜底。"""
    uid = session["user_id"]
    conn = get_db()
    rows = conn.execute(
        "SELECT id, location, message, created_at, edited_at "
        "FROM messages WHERE user_id = ? ORDER BY id DESC",
        (uid,),
    ).fetchall()
    conn.close()
    return jsonify(
        ok=True,
        title="我投过的漂流瓶",
        messages=[dict(r) for r in rows],
    )


@app.route("/edit/<int:msg_id>", methods=["POST"])
@login_required_api
def edit_message(msg_id):
    """编辑自己的留言。"""
    new_text = (request.form.get("message") or "").strip()
    if not new_text:
        return jsonify(ok=False, error="内容不能为空"), 400
    if len(new_text) > 500:
        return jsonify(ok=False, error="不能超过 500 字"), 400

    conn = get_db()
    row = conn.execute("SELECT user_id FROM messages WHERE id = ?", (msg_id,)).fetchone()
    if not row:
        conn.close()
        return jsonify(ok=False, error="漂流瓶不存在"), 404
    if row["user_id"] != session["user_id"]:
        conn.close()
        return jsonify(ok=False, error="只能编辑自己的留言"), 403
    conn.execute(
        "UPDATE messages SET message = ?, edited_at = ? WHERE id = ?",
        (new_text, datetime.now().isoformat(timespec="seconds"), msg_id),
    )
    conn.commit()
    conn.close()
    return jsonify(ok=True, id=msg_id)


@app.route("/delete/<int:msg_id>", methods=["POST"])
@login_required_api
def delete_message(msg_id):
    """删除自己的留言。"""
    conn = get_db()
    row = conn.execute("SELECT user_id FROM messages WHERE id = ?", (msg_id,)).fetchone()
    if not row:
        conn.close()
        return jsonify(ok=False, error="漂流瓶不存在"), 404
    if row["user_id"] != session["user_id"]:
        conn.close()
        return jsonify(ok=False, error="只能删除自己的留言"), 403
    conn.execute("DELETE FROM messages WHERE id = ?", (msg_id,))
    conn.commit()
    conn.close()
    return jsonify(ok=True, id=msg_id)


@app.route("/locations")
def locations():
    """前端用：返回省/市数据。"""
    import json
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static", "data", "cn-regions.json")
    with open(path, "r", encoding="utf-8") as f:
        return jsonify(json.load(f))


@app.errorhandler(404)
def not_found(e):
    return jsonify(ok=False, error="not found"), 404


@app.errorhandler(500)
def server_err(e):
    return jsonify(ok=False, error="server error"), 500


# ============== 启动 ==============

if __name__ == "__main__":
    init_db()
    port = int(os.environ.get("PORT", 8088))
    debug = os.environ.get("FLASK_DEBUG", "0") == "1"
    app.run(host="0.0.0.0", port=port, debug=debug)
