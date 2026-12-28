import frappe
import orjson


INTEGRATION_USER = "sales@haight.ai"

MCP_PATH = "/api/v2/mcp"

# Ausschließlich freigegebene Tools
ALLOWED_TOOLS = {
    "search_doctypes",
    "get_doctype_schema",
    "list_documents",
    "get_document",
    "count_documents",
}

# MCP-Protokollfunktionen
ALLOWED_PROTOCOL_METHODS = {
    "initialize",
    "notifications/initialized",
    "notifications/cancelled",
    "ping",
    "tools/list",
}

# Freigegebene CRM-Dokumenttypen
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

# Endpunkte für OAuth und Anmeldung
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


def deny():
    frappe.flags.disable_traceback = True

    frappe.throw(
        "Haight MCP Security: Operation not permitted.",
        frappe.PermissionError,
    )


def validate_request():

    # Andere Benutzer bleiben unverändert.
    if frappe.session.user != INTEGRATION_USER:
        return

    request = frappe.local.request
    path = request.path
    method = request.method
    cmd = frappe.form_dict.get("cmd")

    # Native MCP-Verbindung
    if path == MCP_PATH:

        # Keine alternativen RPC-Aufrufe.
        if cmd is not None:
            deny()

        validate_mcp_request(request)
        return

    # Explizit erlaubte Authentifizierungsendpunkte.
    if path in AUTH_ENDPOINTS:

        if method not in AUTH_ENDPOINTS[path]:
            deny()

        expected_cmd = path.rsplit("/", 1)[-1]

        if cmd is not None and cmd != expected_cmd:
            deny()

        return

    # Browserbasierte Anmeldung für OAuth.
    if path in {"/", "/login"}:

        if method == "POST" and cmd == "login":
            return

        if (
            path == "/login"
            and method == "GET"
            and cmd is None
        ):
            return

    # Alle anderen HTTP-Zugriffe des
    # Integrationsbenutzers werden gesperrt.
    deny()


def validate_mcp_request(request):

    if request.method != "POST":
        deny()

    if not request.is_json or request.args:
        deny()

    try:
        payload = orjson.loads(request.get_data())
    except (ValueError, UnicodeDecodeError):
        deny()

    # Keine Batch-Anfragen.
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

    # MCP-Verbindungsaufbau und Tool-Discovery.
    if rpc_method in ALLOWED_PROTOCOL_METHODS:
        return

    # Nur explizit erlaubte Tools dürfen laufen.
    if rpc_method != "tools/call":
        deny()

    if set(params) - {"name", "arguments", "_meta"}:
        deny()

    tool_name = params.get("name")
    arguments = params.get("arguments", {})

    if not isinstance(tool_name, str):
        deny()

    if tool_name not in ALLOWED_TOOLS:
        deny()

    if not isinstance(arguments, dict):
        deny()

    # Dokumentzugriff nur auf freigegebene Typen.
    if tool_name != "search_doctypes":

        doctype = arguments.get("doctype")

        if not isinstance(doctype, str):
            deny()

        if doctype not in ALLOWED_DOCTYPES:
            deny()
