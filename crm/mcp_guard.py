import frappe
import orjson


INTEGRATION_USER = "sales@haight.ai"

MCP_PATH = "/api/v2/mcp"


# ==================================================
# ALLOWED MCP TOOLS
# ==================================================

ALLOWED_TOOLS = {
    "search_doctypes",
    "get_doctype_schema",
    "list_documents",
    "get_document",
    "count_documents",
}


# ==================================================
# ALLOWED MCP PROTOCOL METHODS
# ==================================================

ALLOWED_PROTOCOL_METHODS = {
    "initialize",
    "notifications/initialized",
    "notifications/cancelled",
    "ping",
    "tools/list",
}


# ==================================================
# ALLOWED CRM DOCTYPES
# ==================================================

ALLOWED_DOCTYPES = {
    "Contact",
    "CRM Organization",
    "CRM Lead",
    "CRM Deal",
    "CRM Task",
    "FCRM Note",
    "Communication",
    "CRM Lead Status",
    "CRM Deal Status",
    "CRM Lead Source",
    "CRM Lost Reason",
    "CRM Product",
    "CRM Territory",
    "CRM Industry",
    "CRM Call Log",
}


# ==================================================
# AUTHENTICATION ENDPOINTS
# ==================================================

AUTH_ENDPOINTS = {
    "/api/method/login": {"POST"},

    "/api/method/logout": {"POST"},

    "/api/method/frappe.integrations.oauth2.authorize": {
        "GET", "POST"
    },

    "/api/method/frappe.integrations.oauth2.approve": {
        "POST"
    },

    "/api/method/frappe.integrations.oauth2.get_token": {
        "POST"
    },

    "/api/method/frappe.integrations.oauth2.revoke_token": {
        "POST"
    },

    "/api/method/frappe.integrations.oauth2.openid_profile": {
        "GET", "POST"
    },
}


# ==================================================
# DENY UNAUTHORIZED OPERATIONS
# ==================================================

def deny():

    frappe.flags.disable_traceback = True

    frappe.throw(
        "Haight MCP Security: Operation not permitted.",
        frappe.PermissionError,
    )


# ==================================================
# MAIN SECURITY GUARD
# ==================================================

def validate_request():

    user = frappe.session.user
    request = frappe.local.request

    path = request.path
    method = request.method
    cmd = frappe.form_dict.get("cmd")

    # ==============================================
    # MCP SECURITY FOR ALL USERS
    # ==============================================

    if path.rstrip("/") == MCP_PATH:

        # No alternative RPC commands.
        if cmd is not None:
            deny()

        # Let native Frappe authentication handle
        # unauthenticated requests and OAuth challenges.
        if user in (None, "", "Guest"):
            return

        # Apply the same MCP restrictions to every
        # authenticated user, including administrators.
        validate_mcp_request(request)

        return

    # ==============================================
    # NORMAL CRM ACCESS FOR PERSONAL ACCOUNTS
    # ==============================================

    if user != INTEGRATION_USER:
        return

    # ==============================================
    # ADDITIONAL RESTRICTIONS FOR INTEGRATION USER
    # ==============================================

    if path in AUTH_ENDPOINTS:

        if method not in AUTH_ENDPOINTS[path]:
            deny()

        expected_cmd = path.rsplit("/", 1)[-1]

        if cmd is not None and cmd != expected_cmd:
            deny()

        return

    # Browser-based OAuth login.
    if path in {"/", "/login"}:

        if method == "POST" and cmd == "login":
            return

        if (
            path == "/login"
            and method == "GET"
            and cmd is None
        ):
            return

    # Deny all other HTTP requests for the
    # dedicated integration user.
    deny()


# ==================================================
# MCP REQUEST VALIDATION
# ==================================================

def validate_mcp_request(request):

    if request.method != "POST":
        deny()

    if not request.is_json or request.args:
        deny()

    try:
        payload = orjson.loads(request.get_data())
    except (ValueError, UnicodeDecodeError):
        deny()

    # Reject batch requests.
    if not isinstance(payload, dict):
        deny()

    if payload.get("jsonrpc") != "2.0":
        deny()

    if set(payload) - {
        "jsonrpc", "id", "method", "params"
    }:
        deny()

    rpc_method = payload.get("method")
    params = payload.get("params", {})

    if not isinstance(rpc_method, str):
        deny()

    if not isinstance(params, dict):
        deny()

    # Allow MCP initialization and tool discovery.
    if rpc_method in ALLOWED_PROTOCOL_METHODS:
        return

    # Reject all unsupported protocol methods.
    if rpc_method != "tools/call":
        deny()

    if set(params) - {
        "name", "arguments", "_meta"
    }:
        deny()

    tool_name = params.get("name")
    arguments = params.get("arguments", {})

    if not isinstance(tool_name, str):
        deny()

    # Only explicitly allowed tools may execute.
    if tool_name not in ALLOWED_TOOLS:
        deny()

    if not isinstance(arguments, dict):
        deny()

    # Restrict document access to allowed DocTypes.
    if tool_name != "search_doctypes":

        doctype = arguments.get("doctype")

        if not isinstance(doctype, str):
            deny()

        if doctype not in ALLOWED_DOCTYPES:
            deny()
