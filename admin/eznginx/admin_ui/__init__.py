from flask import Blueprint

bp = Blueprint("admin_ui", __name__, template_folder="templates")

# Importing the modules registers their routes on bp. auth must come first: it installs
# the before-request hook that requires an admin session on every non-public endpoint.
from . import auth  # noqa: E402,F401
from . import routes  # noqa: E402,F401
from . import hosts  # noqa: E402,F401
from . import releases  # noqa: E402,F401
from . import certs  # noqa: E402,F401
from . import credentials  # noqa: E402,F401
from . import settings_ui  # noqa: E402,F401
from . import renewals  # noqa: E402,F401
from . import portal_users  # noqa: E402,F401
from . import ops  # noqa: E402,F401
from . import updates_ui  # noqa: E402,F401
