"""
Qatar Foundation Admin Portal — Flask API and static file server.
"""
from __future__ import annotations

import json
import logging
import os
import re
from datetime import datetime, timedelta
from functools import wraps

import secrets
from flask import Flask, Response, jsonify, request, send_from_directory, session
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SKY_DIR = os.path.join(BASE_DIR, "sky")
INSTANCE_DIR = os.path.join(BASE_DIR, "instance")

os.makedirs(INSTANCE_DIR, exist_ok=True)

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-only-change-for-production")
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///" + os.path.join(INSTANCE_DIR, "qf_admin.db").replace(
    "\\", "/"
)
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.permanent_session_lifetime = timedelta(days=30)

db = SQLAlchemy(app)
log = logging.getLogger(__name__)

EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")

CATEGORY_VALUES = frozenset({"technology", "business", "design", "marketing", "data", "other"})
CATEGORY_LABELS = {
    "technology": "Technology",
    "business": "Business",
    "design": "Design",
    "marketing": "Marketing",
    "data": "Data Science",
    "other": "Other",
}


class User(db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(200), nullable=False)
    email = db.Column(db.String(255), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(256), nullable=False)


class PasswordResetToken(db.Model):
    __tablename__ = "password_reset_tokens"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    token = db.Column(db.String(64), unique=True, nullable=False, index=True)
    expires_at = db.Column(db.DateTime, nullable=False)
    user = db.relationship("User", lazy="joined")


class Opportunity(db.Model):
    __tablename__ = "opportunities"
    id = db.Column(db.Integer, primary_key=True)
    admin_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    name = db.Column(db.String(300), nullable=False)
    duration = db.Column(db.String(120), nullable=False)
    start_date = db.Column(db.String(32), nullable=False)
    description = db.Column(db.Text, nullable=False)
    skills_json = db.Column(db.Text, nullable=False)
    category = db.Column(db.String(32), nullable=False)
    future_opportunities = db.Column(db.Text, nullable=False)
    max_applicants = db.Column(db.Integer, nullable=True)

    def skills_list(self) -> list[str]:
        try:
            data = json.loads(self.skills_json)
            return data if isinstance(data, list) else []
        except json.JSONDecodeError:
            return []

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "duration": self.duration,
            "start_date": self.start_date,
            "description": self.description,
            "skills": self.skills_list(),
            "category": self.category,
            "category_label": CATEGORY_LABELS.get(self.category, self.category),
            "future_opportunities": self.future_opportunities,
            "max_applicants": self.max_applicants,
        }


def require_login(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        uid = session.get("user_id")
        if not uid:
            return jsonify({"error": "unauthorized"}), 401
        user = db.session.get(User, uid)
        if not user:
            session.clear()
            return jsonify({"error": "unauthorized"}), 401
        return fn(*args, user=user, **kwargs)

    return wrapper


def valid_email(email: str) -> bool:
    return bool(email and EMAIL_RE.match(email))


@app.route("/")
def admin_portal():
    return send_from_directory(SKY_DIR, "admin.html")


@app.route("/admin.css")
def admin_css():
    return send_from_directory(SKY_DIR, "admin.css")


@app.route("/admin.js")
def admin_js():
    return send_from_directory(SKY_DIR, "admin.js")


@app.post("/api/auth/register")
def register():
    data = request.get_json(silent=True) or {}
    full_name = (data.get("full_name") or "").strip()
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    confirm = data.get("confirm_password") or ""

    if not full_name:
        return jsonify({"error": "validation", "message": "Full name is required."}), 400
    if not valid_email(email):
        return jsonify({"error": "validation", "message": "A valid email is required."}), 400
    if len(password) < 8:
        return jsonify({"error": "validation", "message": "Password must be at least 8 characters."}), 400
    if password != confirm:
        return jsonify({"error": "validation", "message": "Passwords do not match."}), 400

    if User.query.filter_by(email=email).first():
        return (
            jsonify(
                {
                    "error": "email_exists",
                    "message": "An account with this email already exists.",
                }
            ),
            409,
        )

    user = User(
        full_name=full_name,
        email=email,
        password_hash=generate_password_hash(password),
    )
    db.session.add(user)
    db.session.commit()
    return jsonify({"ok": True}), 201


@app.post("/api/auth/login")
def login():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    remember_me = bool(data.get("remember_me"))

    user = User.query.filter_by(email=email).first()
    if not user or not check_password_hash(user.password_hash, password):
        return jsonify({"error": "invalid_credentials", "message": "Invalid email or password"}), 401

    session.clear()
    session["user_id"] = user.id
    session.permanent = remember_me
    return jsonify(
        {
            "ok": True,
            "user": {"email": user.email, "full_name": user.full_name},
        }
    )


@app.post("/api/auth/logout")
def logout():
    session.clear()
    return jsonify({"ok": True})


@app.get("/api/auth/me")
def me():
    uid = session.get("user_id")
    if not uid:
        return jsonify({"authenticated": False}), 200
    user = db.session.get(User, uid)
    if not user:
        session.clear()
        return jsonify({"authenticated": False}), 200
    return jsonify({"authenticated": True, "user": {"email": user.email, "full_name": user.full_name}})


@app.post("/api/auth/forgot-password")
def forgot_password():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()

    user = User.query.filter_by(email=email).first() if valid_email(email) else None
    if user:
        raw = secrets.token_urlsafe(32)
        token = PasswordResetToken(
            user_id=user.id,
            token=raw,
            expires_at=datetime.utcnow() + timedelta(hours=1),
        )
        PasswordResetToken.query.filter_by(user_id=user.id).delete()
        db.session.add(token)
        db.session.commit()
        base = request.host_url.rstrip("/")
        reset_url = f"{base}/password-reset/{raw}"
        log.info("Password reset link for %s: %s", email, reset_url)

    return (
        jsonify(
            {
                "ok": True,
                "message": "If that email is registered, you will receive reset instructions shortly.",
            }
        ),
        200,
    )


RESET_PAGE_OK = """<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><title>Reset password</title>
<style>body{font-family:system-ui,sans-serif;max-width:420px;margin:40px auto;padding:0 16px;}
.err{color:#b00020;}label{display:block;margin:12px 0 4px;}input{width:100%;padding:8px;box-sizing:border-box;}
button{margin-top:16px;padding:10px 16px;cursor:pointer;}</style></head><body>
<h1>Set a new password</h1>
<form method="post">
<label>New password (min 8 characters)</label>
<input type="password" name="password" minlength="8" required>
<label>Confirm password</label>
<input type="password" name="confirm_password" minlength="8" required>
<button type="submit">Update password</button>
</form></body></html>"""

RESET_PAGE_DONE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><title>Password updated</title></head><body>
<p>Your password has been updated. You can close this window and sign in from the admin portal.</p>
</body></html>"""


EXPIRED_RESET_HTML = (
    "<!DOCTYPE html><html><head><meta charset=\"UTF-8\"><title>Link expired</title></head><body>"
    "<p>This password reset link is invalid or has expired. Please request a new one from the admin portal.</p>"
    "</body></html>"
)

RESET_ERR_FORM = (
    "<!DOCTYPE html><html><head><meta charset=\"UTF-8\"><title>Reset password</title>"
    "<style>.err{color:#b00020;}body{font-family:system-ui,sans-serif;max-width:420px;margin:40px auto;padding:0 16px;}"
    "label{display:block;margin:12px 0 4px;}input{width:100%;padding:8px;box-sizing:border-box;}"
    "button{margin-top:16px;padding:10px 16px;cursor:pointer;}</style></head><body>"
    '<p class="err">Passwords must match and be at least 8 characters.</p>'
    "<h1>Set a new password</h1>"
    '<form method="post">'
    "<label>New password (min 8 characters)</label>"
    '<input type="password" name="password" minlength="8" required>'
    "<label>Confirm password</label>"
    '<input type="password" name="confirm_password" minlength="8" required>'
    "<button type=\"submit\">Update password</button>"
    "</form></body></html>"
)


def _reset_token_valid(row: PasswordResetToken | None) -> bool:
    if row is None:
        return False
    return row.expires_at > datetime.utcnow()


@app.route("/password-reset/<token>", methods=["GET", "POST"])
def password_reset(token: str):
    row = PasswordResetToken.query.filter_by(token=token).first()

    if request.method == "GET":
        if not _reset_token_valid(row):
            return EXPIRED_RESET_HTML, 400
        return Response(RESET_PAGE_OK, mimetype="text/html")

    if not _reset_token_valid(row):
        if row:
            db.session.delete(row)
            db.session.commit()
        return EXPIRED_RESET_HTML, 400

    password = request.form.get("password") or ""
    confirm = request.form.get("confirm_password") or ""
    if len(password) < 8 or password != confirm:
        return Response(RESET_ERR_FORM, mimetype="text/html", status=400)

    user = row.user
    user.password_hash = generate_password_hash(password)
    db.session.delete(row)
    db.session.commit()
    return Response(RESET_PAGE_DONE, mimetype="text/html")


@app.get("/api/opportunities")
@require_login
def list_opportunities(user: User):
    items = Opportunity.query.filter_by(admin_id=user.id).order_by(Opportunity.id.desc()).all()
    return jsonify([o.to_dict() for o in items])


def parse_opportunity_payload(data: dict) -> tuple[dict | None, str | None]:
    name = (data.get("name") or "").strip()
    duration = (data.get("duration") or "").strip()
    start_date = (data.get("start_date") or "").strip()
    description = (data.get("description") or "").strip()
    skills = data.get("skills")
    category = (data.get("category") or "").strip().lower()
    future_opportunities = (data.get("future_opportunities") or "").strip()
    max_raw = data.get("max_applicants", None)

    if not name:
        return None, "Opportunity name is required."
    if not duration:
        return None, "Duration is required."
    if not start_date:
        return None, "Start date is required."
    if not description:
        return None, "Description is required."
    if skills is None or (isinstance(skills, list) and len(skills) == 0):
        return None, "At least one skill is required."
    if not category or category not in CATEGORY_VALUES:
        return None, "A valid category is required."
    if not future_opportunities:
        return None, "Future opportunities is required."

    if isinstance(skills, str):
        skill_list = [s.strip() for s in skills.split(",") if s.strip()]
    elif isinstance(skills, list):
        skill_list = [str(s).strip() for s in skills if str(s).strip()]
    else:
        return None, "Invalid skills."

    if not skill_list:
        return None, "At least one skill is required."

    max_applicants = None
    if max_raw is not None and str(max_raw).strip() != "":
        try:
            max_applicants = int(max_raw)
            if max_applicants < 0:
                return None, "Maximum applicants must be a non-negative number."
        except (TypeError, ValueError):
            return None, "Maximum applicants must be a valid number."

    return (
        {
            "name": name,
            "duration": duration,
            "start_date": start_date,
            "description": description,
            "skills_json": json.dumps(skill_list),
            "category": category,
            "future_opportunities": future_opportunities,
            "max_applicants": max_applicants,
        },
        None,
    )


@app.post("/api/opportunities")
@require_login
def create_opportunity(user: User):
    data = request.get_json(silent=True) or {}
    parsed, err = parse_opportunity_payload(data)
    if err:
        return jsonify({"error": "validation", "message": err}), 400
    opp = Opportunity(admin_id=user.id, **parsed)
    db.session.add(opp)
    db.session.commit()
    return jsonify(opp.to_dict()), 201


@app.put("/api/opportunities/<int:opp_id>")
@require_login
def update_opportunity(opp_id: int, user: User):
    opp = db.session.get(Opportunity, opp_id)
    if not opp or opp.admin_id != user.id:
        return jsonify({"error": "not_found"}), 404
    data = request.get_json(silent=True) or {}
    parsed, err = parse_opportunity_payload(data)
    if err:
        return jsonify({"error": "validation", "message": err}), 400
    for k, v in parsed.items():
        setattr(opp, k, v)
    db.session.commit()
    return jsonify(opp.to_dict())


@app.delete("/api/opportunities/<int:opp_id>")
@require_login
def delete_opportunity(opp_id: int, user: User):
    opp = db.session.get(Opportunity, opp_id)
    if not opp or opp.admin_id != user.id:
        return jsonify({"error": "not_found"}), 404
    db.session.delete(opp)
    db.session.commit()
    return "", 204


@app.get("/api/health")
def health():
    return jsonify({"ok": True})


with app.app_context():
    db.create_all()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=True)
