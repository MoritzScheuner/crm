import math

import frappe
import orjson
from frappe.utils import cint


# ==================================================
# USER AND ROLE CONFIGURATION
# ==================================================

INTEGRATION_USER = "sales@haight.ai"
WRITE_ROLE = "Haight AI Write"

MCP_PATH = "/api/v2/mcp"


# ==================================================
# ALLOWED MCP TOOLS
# ==================================================

READ_TOOLS = {
    "search_doctypes",
    "get_doctype_schema",
    "list_documents",
    "get_document",
    "count_documents",
}

WRITE_TOOLS = {
    "create_document",
    "update_document",
}

ALLOWED_PROTOCOL_METHODS = {
    "initialize",
    "notifications/initialized",
    "notifications/cancelled",
    "ping",
    "tools/list",
}


# ==================================================
# ALLOWED READ DOCTYPES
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
# ALLOWED WRITE FIELDS
# ==================================================

WRITE_FIELDS = {

    "CRM Organization": {
        "organization_name",
        "website",
        "company_description",
        "industry",
        "territory",
        "no_of_employees",
        "annual_revenue",
        "currency",
        "linkedin",
    },

    "Contact": {
        "first_name",
        "middle_name",
        "last_name",
        "designation",
        "department",
        "company_name",
        "custom_linked_organization",
        "custom_profile",
        "custom_relationship_type",
        "custom_linkedin_profile",
    },

    "CRM Lead": {
        "first_name",
        "middle_name",
        "last_name",
        "email",
        "phone",
        "mobile_no",
        "organization",
        "custom_linked_organization",
        "custom_existing_contact",
        "website",
        "company_description",
        "linkedin",
        "territory",
        "industry",
        "job_title",
        "source",
        "status",
        "no_of_employees",
        "annual_revenue",
        "lost_reason",
        "lost_notes",
    },

    "CRM Deal": {
        "organization",
        "organization_name",
        "contact",
        "lead",
        "lead_name",
        "status",
        "next_step",
        "probability",
        "expected_deal_value",
        "deal_value",
        "currency",
        "expected_closure_date",
        "source",
        "first_name",
        "last_name",
        "email",
        "phone",
        "mobile_no",
        "job_title",
        "website",
        "company_description",
        "linkedin",
        "industry",
        "territory",
        "lost_reason",
        "lost_notes",
    },

    "FCRM Note": {
        "title",
        "content",
    },

    "CRM Task": {
        "title",
        "description",
        "priority",
        "status",
        "start_date",
        "due_date",
    },
}


# These fields may only be supplied when
# creating a new document.

CREATE_ONLY_FIELDS = {

    "Contact": {
        "email_ids",
        "phone_nos",
    },

    "FCRM Note": {
        "reference_doctype",
        "reference_docname",
    },

    "CRM Task": {
        "reference_doctype",
        "reference_docname",
    },
}


# Allowed parent records for notes and tasks.

ALLOWED_REFERENCE_DOCTYPES = {
    "CRM Lead",
    "CRM Deal",
    "CRM Organization",
    "Contact",
}


NUMERIC_FIELDS = {
    "annual_revenue",
    "expected_deal_value",
    "deal_value",
    "probability",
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

    # Apply MCP restrictions to all users.

    if path.rstrip("/") == MCP_PATH:

        if cmd is not None:
            deny()

        # Native authentication handles
        # unauthenticated requests.

        if user in (None, "", "Guest"):
            return

        validate_mcp_request(request)
        return

    # Regular CRM access for personal accounts.

    if user != INTEGRATION_USER:
        return

    # Additional restrictions for integration user.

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

    # Deny other HTTP access for integration user.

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

    if rpc_method in ALLOWED_PROTOCOL_METHODS:
        return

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

    if not isinstance(arguments, dict):
        deny()

    # Read operations.

    if tool_name in READ_TOOLS:

        if tool_name != "search_doctypes":

            doctype = arguments.get("doctype")

            if not isinstance(doctype, str):
                deny()

            if doctype not in ALLOWED_DOCTYPES:
                deny()

        return

    # Restricted write operations.

    if tool_name in WRITE_TOOLS:

        validate_write_request(
            tool_name,
            arguments
        )

        return

    # All other tools are blocked by default.

    deny()


# ==================================================
# WRITE AUTHORIZATION
# ==================================================

def validate_write_request(tool_name, arguments):

    user = frappe.session.user

    # Personal accounts remain read-only via MCP.

    if user != INTEGRATION_USER:
        deny()

    # Explicit write role is mandatory.

    if WRITE_ROLE not in frappe.get_roles(user):
        deny()

    is_create = tool_name == "create_document"

    expected_arguments = (
        {"doctype", "data"}
        if is_create
        else {"doctype", "name", "data"}
    )

    if set(arguments) != expected_arguments:
        deny()

    doctype = arguments.get("doctype")
    data = arguments.get("data")

    if not isinstance(doctype, str):
        deny()

    if doctype not in WRITE_FIELDS:
        deny()

    if not isinstance(data, dict) or not data:
        deny()

    allowed_fields = set(WRITE_FIELDS[doctype])

    if is_create:
        allowed_fields.update(
            CREATE_ONLY_FIELDS.get(doctype, set())
        )

    # Reject system fields and unknown fields.

    if set(data) - allowed_fields:
        deny()

    # Block deal writes if ERPNext integration
    # becomes enabled in the future.

    if doctype == "CRM Deal":

        if cint(
            frappe.db.get_single_value(
                "ERPNext CRM Settings", "enabled"
            )
        ):
            deny()

    # Native Frappe permission checks.

    existing_doc = None

    if is_create:

        if not frappe.has_permission(
            doctype, ptype="create"
        ):
            deny()

    else:

        name = arguments.get("name")

        if not isinstance(name, str) or not name.strip():
            deny()

        existing_doc = frappe.get_doc(doctype, name)

        existing_doc.check_permission("write")

    # Validate submitted fields.

    for fieldname, value in data.items():

        if fieldname in {"email_ids", "phone_nos"}:

            if doctype != "Contact" or not is_create:
                deny()

            validate_contact_rows(fieldname, value)

        else:

            validate_scalar(fieldname, value)

    # Notes and tasks must reference an allowed,
    # readable CRM record.

    if doctype in {"FCRM Note", "CRM Task"}:

        if is_create:

            validate_reference(
                data.get("reference_doctype"),
                data.get("reference_docname"),
            )

        else:

            validate_reference(
                existing_doc.get("reference_doctype"),
                existing_doc.get("reference_docname"),
            )


# ==================================================
# SCALAR FIELD VALIDATION
# ==================================================

def validate_scalar(fieldname, value):

    # Native Frappe validation determines
    # whether an individual field may be empty.

    if value is None:
        return

    if fieldname in NUMERIC_FIELDS:

        if type(value) not in (int, float):
            deny()

        if not math.isfinite(value) or value < 0:
            deny()

        if fieldname == "probability" and value > 100:
            deny()

        return

    # Other permitted fields must be strings.
    # No nested objects or arbitrary child tables.

    if not isinstance(value, str):
        deny()

    if len(value) > 50000:
        deny()


# ==================================================
# CONTACT CHILD TABLE VALIDATION
# ==================================================

def validate_contact_rows(fieldname, rows):

    # Only allowed during creation of a Contact.

    if not isinstance(rows, list) or len(rows) > 20:
        deny()

    if fieldname == "email_ids":

        required_field = "email_id"

        allowed_fields = {
            "email_id",
            "is_primary",
        }

    elif fieldname == "phone_nos":

        required_field = "phone"

        allowed_fields = {
            "phone",
            "is_primary_phone",
            "is_primary_mobile_no",
        }

    else:
        deny()

    for row in rows:

        if not isinstance(row, dict):
            deny()

        if set(row) - allowed_fields:
            deny()

        value = row.get(required_field)

        if not isinstance(value, str) or not value.strip():
            deny()

        if len(value) > 320:
            deny()

        for key in allowed_fields - {required_field}:

            if key in row:

                flag = row[key]

                if type(flag) not in (bool, int):
                    deny()

                if flag not in (0, 1):
                    deny()


# ==================================================
# CRM REFERENCE VALIDATION
# ==================================================

def validate_reference(doctype, name):

    if not isinstance(doctype, str):
        deny()

    if doctype not in ALLOWED_REFERENCE_DOCTYPES:
        deny()

    if not isinstance(name, str) or not name.strip():
        deny()

    reference = frappe.get_doc(doctype, name)

    reference.check_permission("read")
