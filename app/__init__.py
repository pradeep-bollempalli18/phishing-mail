"""
Flask Application Factory
"""
from flask import Flask
import os


def create_app():
    app = Flask(
        __name__,
        template_folder=os.path.join(os.path.dirname(os.path.dirname(__file__)), "templates"),
        static_folder=os.path.join(os.path.dirname(os.path.dirname(__file__)), "static"),
    )
    app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "phishing-detector-secret-key")
    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16 MB max upload

    from app.routes import main_bp
    app.register_blueprint(main_bp)

    return app
