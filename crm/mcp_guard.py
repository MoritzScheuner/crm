import math
import base64
import binascii
import io
import re
import warnings
import uuid

import frappe
import orjson
from frappe.utils import cint


# ==================================================
# USER AND ROLE CONFIGURATION
# ==================================================

# The integration account keeps its dedicated HTTP restrictions.
INTEGRATION_USER = "sales@haight.ai"
PERSONAL_MCP_USERS = frozenset({
    "moritz.scheuner@haight.ai",
    "ismail.baris@haight.ai",
})
APPROVED_MCP_USERS = PERSONAL_MCP_USERS | {INTEGRATION_USER}
WRITE_ROLE = "Haight AI Write"

# Design is opt-in via a separate role. Actual handler overrides must resolve.
DESIGN_DOCTYPES = {"Custom Field", "Property Setter", "CRM Fields Layout",
                   "CRM View Settings", "CRM Dashboard"}

MCP_PATH = "/api/v2/mcp"

# Enabled only when the running Frappe registry resolves our sanitizer.
# An older Frappe version or missing hook fails closed for image uploads.
ENABLE_IMAGE_UPLOADS = True
MAX_IMAGE_BYTES = 1024 * 1024
MAX_IMAGE_SIDE = 2048

IMAGE_FIELDS = {
    "CRM Organization": "organization_logo",
    "Contact": "image",
}

BUSINESS_ADDRESS_TYPES = {
    "Office", "Plant", "Postal", "Shop", "Subsidiary", "Warehouse",
}

ADDRESS_FIELDS = {
    "address_title", "address_type", "address_line1", "address_line2",
    "city", "county", "state", "country", "pincode", "email_id", "phone",
    "links",
}

RELATIONSHIP_TYPES = {
    "Advisor", "Customer / Prospect", "Partner", "Investor", "Other",
}

GENERIC_EMAIL_DOMAINS = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com",
    "hotmail.de", "hotmail.co.uk", "live.com", "live.de", "msn.com",
    "yahoo.com", "yahoo.co.jp", "yahoo.de", "ymail.com", "rocketmail.com",
    "gmx.de", "gmx.net", "gmx.com", "web.de", "mail.com",
    "icloud.com", "me.com", "mac.com", "proton.me", "protonmail.com",
    "pm.me", "aol.com", "t-online.de", "yandex.com", "yandex.ru",
    "mail.ru", "qq.com", "163.com", "126.com", "naver.com", "daum.net",
}

DOMAIN_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
DOMAIN_TLD = re.compile(r"(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})")
FILE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}\.(?:png|jpg|jpeg|webp)", re.IGNORECASE)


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
        "custom_email_domains",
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

    "CRM Deal": {"contacts"},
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


def require_mcp_role(role):
    """Authorize the authenticated identity, never an identity from tool data."""
    user = frappe.session.user
    if user not in APPROVED_MCP_USERS or role not in frappe.get_roles(user):
        deny()
    return user


def is_bearer_request(request):
    # Frappe OAuth uses the Authorization: Bearer header. Never log the token.
    header = request.headers.get("Authorization", "")
    return isinstance(header, str) and bool(re.match(r"^\s*bearer(?:\s|$)", header, re.I))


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

    # Keep normal personal Desk sessions and existing non-OAuth API-key access
    # unchanged. Restrict ALL OAuth bearer requests for these two identities
    # outside MCP; otherwise an admin-scoped OAuth token could call REST/RPC.
    # This intentionally also affects unrelated OAuth clients of these users.
    if user != INTEGRATION_USER:
        if user not in PERSONAL_MCP_USERS or not is_bearer_request(request):
            return

    # Dedicated integration user or approved personal OAuth bearer request:
    # allow only the pre-existing authentication endpoints, not generic REST.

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

            if doctype in DESIGN_DOCTYPES:
                from crm import mcp_design_guard as design
                if tool_name == "get_document":
                    require_design_override(tool_name)
                design.validate_read(tool_name, arguments)
            elif doctype == "Address":
                validate_address_read(tool_name, arguments)
            elif doctype not in ALLOWED_DOCTYPES:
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

    # Admin privileges alone are not authorization for MCP writes.
    require_mcp_role(WRITE_ROLE)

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

    if not isinstance(data, dict) or not data:
        deny()

    if doctype in DESIGN_DOCTYPES:
        from crm import mcp_design_guard as design
        require_design_override(tool_name)
        design.validate_write(tool_name, arguments)
        return

    if doctype == "File":
        if not is_create or not ENABLE_IMAGE_UPLOADS:
            deny()
        require_image_override()
        validate_image_upload(data)
        return

    if doctype == "Address":
        if not is_create:
            deny()
        validate_address_create(data)
        return

    if doctype not in WRITE_FIELDS:
        deny()

    allowed_fields = set(WRITE_FIELDS[doctype])

    if is_create:
        allowed_fields.update(
            CREATE_ONLY_FIELDS.get(doctype, set())
        )

    # A parent must exist before we attach an address or an uploaded image.
    if not is_create and doctype in IMAGE_FIELDS:
        allowed_fields.add("address")
        if ENABLE_IMAGE_UPLOADS:
            allowed_fields.add(IMAGE_FIELDS[doctype])

    # Reject system fields and unknown fields.

    dynamic_fields = set(data) - allowed_fields
    if dynamic_fields:
        if any(not isinstance(f, str) or not f.startswith("custom_haight_ai_") for f in dynamic_fields):
            deny()
        from crm import mcp_design_guard as design
        for field in dynamic_fields:
            design.validate_dynamic_value(doctype, field, data[field])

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

    # Check linked records and prevent inconsistent relationships.
    validate_relationships(doctype, data, existing_doc)

    # Validate submitted fields.

    for fieldname, value in data.items():

        if fieldname in dynamic_fields:
            continue

        if fieldname in {"email_ids", "phone_nos"}:

            if doctype != "Contact" or not is_create:
                deny()

            validate_contact_rows(fieldname, value)

        elif fieldname == "contacts":
            if doctype != "CRM Deal" or not is_create:
                deny()
            validate_deal_contacts(value, data)
        elif fieldname == "custom_email_domains":
            if doctype != "CRM Organization":
                deny()
            validate_email_domains(value, existing_doc)
        elif fieldname == "address":
            if is_create or doctype not in IMAGE_FIELDS:
                deny()
            validate_address_link(doctype, existing_doc, value)
        elif fieldname == IMAGE_FIELDS.get(doctype):
            if is_create or not ENABLE_IMAGE_UPLOADS:
                deny()
            require_image_override()
            validate_image_link(doctype, existing_doc, fieldname, value)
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

# ==================================================
# CRM RELATIONSHIPS
# ==================================================

def require_link(doctype, name, permission="read"):
    if not isinstance(name, str) or not name.strip() or len(name) > 140:
        deny()
    doc = frappe.get_doc(doctype, name)
    doc.check_permission(permission)
    return doc


def effective_value(data, existing, field):
    return data[field] if field in data else (existing.get(field) if existing else None)


def linked_contact_organization(contact):
    return contact.get("custom_linked_organization")


def check_contact_organization(contact, organization):
    linked = linked_contact_organization(contact)
    if linked and organization and linked != organization:
        deny()


def check_fetched_values(data, source, mapping):
    # Prevent explicit contradictions; Frappe may fill omitted values.
    if not source:
        return
    for target, field in mapping.items():
        value = source.get(field)
        if target in data and value not in (None, "") and data[target] != value:
            deny()


def validate_relationships(doctype, data, existing):
    if doctype == "Contact":
        if not {"custom_linked_organization", "company_name", "custom_relationship_type"} & set(data):
            return
        if "custom_relationship_type" in data and (not isinstance(data["custom_relationship_type"], str) or data["custom_relationship_type"] not in RELATIONSHIP_TYPES):
            deny()
        organization = effective_value(data, existing, "custom_linked_organization")
        if "custom_linked_organization" in data and not organization:
            deny()
        if organization:
            org = require_link("CRM Organization", organization)
            # Existing Contact Before Save script uses the linked document ID.
            if "company_name" in data and data["company_name"] != org.name:
                deny()
        return

    if doctype == "CRM Lead":
        org_fields = {
            "organization": "organization_name", "website": "website",
            "company_description": "company_description", "territory": "territory",
            "industry": "industry", "no_of_employees": "no_of_employees",
        }
        contact_fields = {
            "first_name": "first_name", "last_name": "last_name",
            "email": "email_id", "mobile_no": "mobile_no", "job_title": "designation",
        }
        link_fields = {"custom_linked_organization", "custom_existing_contact"}
        if not (link_fields | set(org_fields) | set(contact_fields)) & set(data):
            return
        organization = effective_value(data, existing, "custom_linked_organization")
        contact = effective_value(data, existing, "custom_existing_contact")
        for field in link_fields:
            if field in data and not data[field]:
                deny()
        org_doc = require_link("CRM Organization", organization) if organization else None
        contact_doc = require_link("Contact", contact) if contact else None
        if contact_doc:
            check_contact_organization(contact_doc, organization)
        check_fetched_values(data, org_doc, org_fields)
        check_fetched_values(data, contact_doc, contact_fields)
        return

    if doctype == "CRM Deal":
        link_fields = {"organization", "contact", "lead", "contacts"}
        org_fields = {"organization_name": "organization_name",
                      "website": "website", "territory": "territory"}
        if not (link_fields | set(org_fields)) & set(data):
            return
        organization = effective_value(data, existing, "organization")
        contact = effective_value(data, existing, "contact")
        lead = effective_value(data, existing, "lead")
        for field in {"organization", "contact", "lead"}:
            if field in data and not data[field]:
                deny()
        org_doc = require_link("CRM Organization", organization) if organization else None
        if contact:
            contact_doc = require_link("Contact", contact)
            check_contact_organization(contact_doc, organization)
        if lead:
            lead_doc = require_link("CRM Lead", lead)
            lead_org = lead_doc.get("custom_linked_organization")
            if organization and lead_org and lead_org != organization:
                deny()
            lead_contact = lead_doc.get("custom_existing_contact")
            if lead_contact:
                check_contact_organization(require_link("Contact", lead_contact), organization)
        # When changing the organization of an existing Deal, also check
        # its existing linked contacts; never replace the table here.
        if existing and "organization" in data:
            for row in existing.get("contacts") or []:
                if row.get("contact"):
                    check_contact_organization(require_link("Contact", row.get("contact")), organization)
        check_fetched_values(data, org_doc, org_fields)


def validate_deal_contacts(rows, data):
    if not isinstance(rows, list) or not 1 <= len(rows) <= 20:
        deny()
    seen = set()
    primary = []
    organization = data.get("organization")
    for row in rows:
        if not isinstance(row, dict) or set(row) - {"contact", "is_primary", "custom_relationship_type"}:
            deny()
        name = row.get("contact")
        contact = require_link("Contact", name)
        if name in seen:
            deny()
        seen.add(name)
        check_contact_organization(contact, organization)
        flag = row.get("is_primary", 0)
        if type(flag) not in (bool, int) or flag not in (0, 1):
            deny()
        if flag:
            primary.append(name)
        if "custom_relationship_type" in row and (not isinstance(row["custom_relationship_type"], str) or row["custom_relationship_type"] not in RELATIONSHIP_TYPES):
            deny()
    if len(primary) != 1:
        deny()
    if data.get("contact") and data["contact"] != primary[0]:
        deny()


# ==================================================
# EMAIL DOMAINS — canonical newline-delimited format
# ==================================================

def parse_legacy_domains(value):
    if not isinstance(value, str):
        return set()
    return {item.strip().lower().rstrip(".") for item in re.split(r"[\s,;]+", value) if item.strip()}


def valid_business_domain(domain):
    if not isinstance(domain, str) or len(domain) > 253:
        return False
    labels = domain.split(".")
    if len(labels) < 2 or not all(DOMAIN_LABEL.fullmatch(label) for label in labels):
        return False
    if not DOMAIN_TLD.fullmatch(labels[-1]):
        return False
    return not any(domain == x or domain.endswith("." + x) for x in GENERIC_EMAIL_DOMAINS)


def validate_email_domains(value, existing):
    if not isinstance(value, str) or len(value) > 4096:
        deny()
    domains = value.split("\n")
    if not 1 <= len(domains) <= 30 or len(set(domains)) != len(domains):
        deny()
    if not all(valid_business_domain(domain) for domain in domains):
        deny()
    previous = {d for d in parse_legacy_domains(existing.get("custom_email_domains") if existing else "") if valid_business_domain(d)}
    if not previous.issubset(domains):
        deny()
    added = set(domains) - previous
    if added:
        # Internal collision check; data of other organizations is not
        # returned and cannot be selected by the caller.
        for org in frappe.get_all("CRM Organization", fields=["name", "custom_email_domains"]):
            if existing and org.get("name") == existing.name:
                continue
            if added & parse_legacy_domains(org.get("custom_email_domains")):
                deny()


# ==================================================
# ADDRESS — business-only, scoped to approved parents
# ==================================================

def address_rows(rows, permission):
    if not isinstance(rows, (list, tuple)) or not 1 <= len(rows) <= 2:
        deny()
    result = {}
    for row in rows:
        dt, name = row.get("link_doctype"), row.get("link_name")
        if not isinstance(dt, str) or dt not in IMAGE_FIELDS or dt in result:
            deny()
        result[dt] = require_link(dt, name, permission)
    if "Contact" in result and "CRM Organization" in result:
        check_contact_organization(result["Contact"], result["CRM Organization"].name)
    return result


def validate_address_create(data):
    if set(data) - ADDRESS_FIELDS:
        deny()
    if not isinstance(data.get("address_type"), str) or data["address_type"] not in BUSINESS_ADDRESS_TYPES:
        deny()
    for field in {"address_title", "address_line1", "city", "country"}:
        if not isinstance(data.get(field), str) or not data[field].strip():
            deny()
    rows = data.get("links")
    if not isinstance(rows, list):
        deny()
    if any(not isinstance(row, dict) or set(row) != {"link_doctype", "link_name"} for row in rows):
        deny()
    address_rows(rows, "write")
    for key, value in data.items():
        if key != "links":
            if not isinstance(value, str) or len(value) > 500:
                deny()
    if not frappe.has_permission("Address", ptype="create"):
        deny()


def validate_address_read(tool, arguments):
    if tool == "get_doctype_schema":
        if set(arguments) != {"doctype"}:
            deny()
        return
    # No unrestricted Address listing, counting, or child-table search.
    if tool != "get_document" or set(arguments) != {"doctype", "name"}:
        deny()
    address = require_link("Address", arguments.get("name"))
    if address.get("address_type") not in BUSINESS_ADDRESS_TYPES:
        deny()
    address_rows(address.get("links"), "read")


def validate_address_link(doctype, existing, name):
    if not existing:
        deny()
    address = require_link("Address", name)
    if address.get("address_type") not in BUSINESS_ADDRESS_TYPES:
        deny()
    parents = address_rows(address.get("links"), "read")
    if doctype not in parents or parents[doctype].name != existing.name:
        deny()


# ==================================================
# IMAGE UPLOAD — private, canonical re-encoding through native tool override
# ==================================================

def validate_image_upload(data):
    fields = {"file_name", "content", "decode", "is_private",
              "attached_to_doctype", "attached_to_name", "attached_to_field"}
    if set(data) != fields:
        deny()
    dt, field = data.get("attached_to_doctype"), data.get("attached_to_field")
    if not isinstance(dt, str) or dt not in IMAGE_FIELDS or field != IMAGE_FIELDS[dt]:
        deny()
    # Only actual private file uploads; no remote URLs, paths or arbitrary attachments.
    if type(data["decode"]) not in (bool, int) or data["decode"] != 1:
        deny()
    if type(data["is_private"]) not in (bool, int) or data["is_private"] != 1:
        deny()
    name = data["file_name"]
    if not isinstance(name, str) or not FILE_NAME.fullmatch(name):
        deny()
    require_link(dt, data.get("attached_to_name"), "write")
    content = data["content"]
    if not isinstance(content, str) or not content or len(content) > 4 * ((MAX_IMAGE_BYTES + 2) // 3):
        deny()
    try:
        raw = base64.b64decode(content, validate=True)
    except (ValueError, binascii.Error):
        deny()
    if not raw or len(raw) > MAX_IMAGE_BYTES:
        deny()
    extension = name.rsplit(".", 1)[1].lower()
    expected_format = {"png": "PNG", "jpg": "JPEG", "jpeg": "JPEG", "webp": "WEBP"}[extension]
    from PIL import Image, ImageOps, UnidentifiedImageError
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(io.BytesIO(raw), formats=[expected_format]) as im:
                good = (im.format == expected_format and
                        0 < im.width <= MAX_IMAGE_SIDE and 0 < im.height <= MAX_IMAGE_SIDE and
                        not getattr(im, "is_animated", False) and
                        getattr(im, "n_frames", 1) == 1)
                if good:
                    im.verify()
            if good:
                with Image.open(io.BytesIO(raw), formats=[expected_format]) as im:
                    im.load()
                    oriented = ImageOps.exif_transpose(im)
                    mode = "RGBA" if expected_format != "JPEG" and (
                        "A" in oriented.getbands() or "transparency" in oriented.info
                    ) else "RGB"
                    converted = oriented.convert(mode)
                    # New pixel-only image: do not copy source metadata or trailing bytes.
                    clean = Image.new(mode, converted.size)
                    clean.paste(converted)
                    output = io.BytesIO()
                    options = {"quality": 90} if expected_format in {"JPEG", "WEBP"} else {}
                    clean.save(output, format=expected_format, **options)
                    sanitized = output.getvalue()
    except (OSError, ValueError, SyntaxError, EOFError, UnidentifiedImageError,
            Image.DecompressionBombError, Image.DecompressionBombWarning):
        deny()
    if not good or not sanitized or len(sanitized) > MAX_IMAGE_BYTES:
        deny()
    if not frappe.has_permission("File", ptype="create"):
        deny()
    return sanitized, {"PNG": "png", "JPEG": "jpg", "WEBP": "webp"}[expected_format]


def require_image_override():
    # Verify the actual runtime implementation, not just the configured hook.
    # Older framework versions must never receive the original unsanitized image.
    try:
        from frappe.mcp.tools import resolve_handler
        from frappe.mcp.tools.documents import CREATE_DOCUMENT
        handler = resolve_handler(CREATE_DOCUMENT)
    except (ImportError, AttributeError):
        deny()
    if handler is not guarded_create_document:
        deny()


def require_design_override(tool_name):
    # The auth hook must not allow a design operation if its constrained
    # handler is missing or overridden by a different app.
    try:
        from frappe.mcp.tools import resolve_handler
        from frappe.mcp.tools.documents import CREATE_DOCUMENT, UPDATE_DOCUMENT, GET_DOCUMENT
        registry = {
            "create_document": (CREATE_DOCUMENT, guarded_create_document),
            "update_document": (UPDATE_DOCUMENT, guarded_update_document),
            "get_document": (GET_DOCUMENT, guarded_get_document),
        }
        tool, expected = registry[tool_name]
        handler = resolve_handler(tool)
    except (ImportError, AttributeError, KeyError):
        deny()
    if handler is not expected:
        deny()


def guarded_get_document(doctype, name):
    from frappe.mcp.tools.documents import get_document as native_get
    if doctype in DESIGN_DOCTYPES:
        from crm import mcp_design_guard as design
        design.validate_read("get_document", {"doctype": doctype, "name": name})
        return design.project(doctype, native_get(doctype, name))
    return native_get(doctype, name)


def guarded_update_document(doctype, name, data):
    from frappe.mcp.tools.documents import update_document as native_update
    validate_write_request("update_document", {"doctype": doctype, "name": name, "data": data})
    if doctype in DESIGN_DOCTYPES:
        from crm import mcp_design_guard as design
        return design.project(doctype, native_update(doctype, name, design.prepare_update(doctype, name, data)))
    return native_update(doctype, name, data)


def guarded_create_document(doctype, data):
    """Preserve native writes and the image sanitizer. Constrain design data."""
    from frappe.mcp.tools.documents import create_document as native_create_document

    if doctype != "File":
        # Requests still pass the existing global auth hook.
        validate_write_request("create_document", {"doctype": doctype, "data": data})
        if doctype in DESIGN_DOCTYPES:
            from crm import mcp_design_guard as design
            return design.project(doctype, native_create_document(doctype, design.prepare_create(doctype, data)))
        return native_create_document(doctype, data)

    # Defense in depth: repeat authorization at the actual handler boundary.
    if not ENABLE_IMAGE_UPLOADS:
        deny()
    actor = require_mcp_role(WRITE_ROLE)
    if not isinstance(data, dict):
        deny()
    sanitized, ext = validate_image_upload(data)
    safe_data = dict(data)
    safe_data["content"] = base64.b64encode(sanitized).decode("ascii")
    safe_data["file_name"] = "haight-mcp-" + uuid.uuid4().hex + "." + ext
    safe_data["decode"] = 1
    safe_data["is_private"] = 1

    # Invoke Frappe's original implementation with its normal permission and
    # controller checks. Never use ignore_permissions, set_value or direct SQL.
    result = native_create_document("File", safe_data)
    if not isinstance(result, dict):
        deny()
    file_doc = require_link("File", result.get("name"))
    if (file_doc.get("owner") != actor
            or file_doc.get("file_name") != safe_data["file_name"]
            or cint(file_doc.get("is_private")) != 1
            or cint(file_doc.get("is_folder") or 0) != 0
            or file_doc.get("attached_to_doctype") != data["attached_to_doctype"]
            or file_doc.get("attached_to_name") != data["attached_to_name"]
            or file_doc.get("attached_to_field") != data["attached_to_field"]
            or not 0 < cint(file_doc.get("file_size")) <= MAX_IMAGE_BYTES):
        deny()
    url = file_doc.get("file_url")
    if not valid_private_image_url(url):
        deny()
    # Frappe may deduplicate files. Do not silently link a different stored blob.
    # An unexpected storage transformation is rejected rather than trusted.
    if file_doc.get_content() != sanitized:
        deny()
    # No binary content, hashes, or unnecessary File fields in the response.
    return {"name": file_doc.name, "file_url": url, "file_name": file_doc.get("file_name"),
            "is_private": 1, "attached_to_doctype": data["attached_to_doctype"],
            "attached_to_name": data["attached_to_name"],
            "attached_to_field": data["attached_to_field"]}


def valid_private_image_url(url):
    return isinstance(url, str) and len(url) <= 512 and bool(
        re.fullmatch(r"/private/files/[A-Za-z0-9_-]+\.(?:png|jpg|jpeg|webp)", url, re.IGNORECASE)
    )


def validate_image_link(doctype, existing, field, url):
    if not existing or not isinstance(url, str) or len(url) > 512:
        deny()
    # Accept only the native private file path returned by the upload.
    # Reject external URLs, URL fragments, query strings, percent-escapes and traversal.
    if not valid_private_image_url(url):
        deny()
    matches = frappe.get_all("File", filters={
        "file_url": url, "attached_to_doctype": doctype,
        "attached_to_name": existing.name, "attached_to_field": field,
        "is_private": 1, "is_folder": 0, "owner": frappe.session.user,
    }, fields=["name", "file_size", "file_name"], limit=2)
    # Verify native read permission for the referenced attachment.
    for m in matches:
        if (isinstance(m.get("file_name"), str)
                and re.fullmatch(r"haight-mcp-[0-9a-f]{32}\.(?:png|jpg|webp)", m["file_name"])
                and 0 < cint(m.get("file_size")) <= MAX_IMAGE_BYTES):
            require_link("File", m["name"])
            return
    deny()
