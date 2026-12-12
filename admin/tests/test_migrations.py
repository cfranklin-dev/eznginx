"""The migration history must produce exactly the schema the models describe."""
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext

from eznginx.extensions import db


def test_migrations_match_models(app):
    with app.app_context():
        with db.engine.connect() as conn:
            diff = compare_metadata(MigrationContext.configure(conn), db.metadata)
    assert diff == [], "models changed without a migration: %r" % diff


def test_0007_keeps_existing_hosts_on_https(app):
    from flask_migrate import downgrade, upgrade
    from sqlalchemy import text

    with app.app_context():
        downgrade(revision="0006")
        db.session.execute(text(
            "INSERT INTO proxy_host (domain, aliases_json, upstream_type, upstream_scheme, upstream_host, "
            "upstream_port, websockets, max_body_mb, hsts, hsts_preload, enabled, auth_required, created_at, "
            "updated_at) VALUES ('old.example.com', '[]', 'docker', 'http', 'app', 80, 0, 25, 1, 0, 1, 0, "
            "'2026-01-01', '2026-01-01')"))
        db.session.commit()
        upgrade()
        assert db.session.execute(text("SELECT https_mode FROM proxy_host")).scalar() == "redirect"
        db.session.execute(text("INSERT INTO proxy_host (domain, aliases_json, upstream_type, upstream_scheme, "
                                "upstream_host, upstream_port, websockets, max_body_mb, hsts, hsts_preload, "
                                "enabled, auth_required, created_at, updated_at) VALUES ('new.example.com', '[]', "
                                "'docker', 'http', 'app', 80, 0, 25, 1, 0, 1, 0, '2026-01-01', '2026-01-01')"))
        assert db.session.execute(text(
            "SELECT https_mode FROM proxy_host WHERE domain = 'new.example.com'")).scalar() == "off"
        db.session.rollback()
