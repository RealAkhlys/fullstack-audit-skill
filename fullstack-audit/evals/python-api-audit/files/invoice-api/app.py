import os
import secrets

from flask import Flask, jsonify, request
from flask_login import LoginManager, login_user
from werkzeug.security import check_password_hash, generate_password_hash

from invoices import bp
from models import Invoice, User, db


def create_app(database_uri="sqlite:///invoices.db"):
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
        SQLALCHEMY_DATABASE_URI=database_uri,
        SESSION_COOKIE_SAMESITE="Lax",
    )
    db.init_app(app)

    login_manager = LoginManager(app)

    @login_manager.user_loader
    def load_user(user_id):
        return db.session.get(User, int(user_id))

    @app.post("/login")
    def login():
        data = request.get_json(silent=True) or {}
        user = User.query.filter_by(email=data.get("email")).first()
        if not user or not check_password_hash(user.password_hash, str(data.get("password", ""))):
            return jsonify(error="invalid credentials"), 401
        login_user(user)
        return jsonify(ok=True)

    app.register_blueprint(bp)

    with app.app_context():
        db.create_all()
        seed()
    return app


def seed():
    if User.query.first():
        return
    for user_id, name in ((1, "alice"), (2, "bob")):
        db.session.add(User(id=user_id, email=f"{name}@example.com",
                            password_hash=generate_password_hash(f"{name}-demo-pass")))
    db.session.add_all([
        Invoice(id=1, owner_id=1, customer="Acme Ltd", total=1200),
        Invoice(id=2, owner_id=2, customer="Globex", total=5400),
    ])
    db.session.commit()


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=4318)
