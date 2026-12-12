"""Auth portal served to nginx on :9000: /verify (auth_request), /login, /logout."""
from flask import Blueprint

bp = Blueprint("auth_portal", __name__, template_folder="templates")

from . import routes  # noqa: E402,F401  (registers routes on bp)
