"""Constrained CRM design operations for the existing native MCP endpoint.

No deletion methods, schema removal, arbitrary code, or permission changes.
All mutations still use native Frappe CRUD with its document permissions.
"""
import json
import math
import re
from collections import Counter
from datetime import date
from urllib.parse import urlsplit

import frappe
from frappe.utils import cint

DESIGN_ROLE = "Haight AI Design"
DESIGN_TYPES = {
    "Custom Field", "Property Setter", "CRM Fields Layout",
    "CRM View Settings", "CRM Dashboard",
}
TARGETS = {"CRM Organization", "Contact", "CRM Lead", "CRM Deal", "CRM Task", "FCRM Note"}
VIEW_TARGETS = {"CRM Organization", "Contact", "CRM Lead", "CRM Deal"}
LAYOUT_TARGETS = TARGETS | {"Address", "CRM Call Log"}
FIELD_PREFIX = "custom_haight_ai_"
FIELD_TYPES = {"Data", "Small Text", "Text", "Long Text", "Int", "Float",
               "Check", "Date", "Select", "Link"}
LINK_TARGETS = VIEW_TARGETS | {"CRM Territory", "CRM Industry", "CRM Lead Status", "CRM Deal Status"}
STRUCTURAL = {"Tab Break", "Section Break", "Column Break", "Heading", "Fold"}
UNSAFE_TYPES = {"Password", "Code", "HTML", "HTML Editor", "Vue Component", "Button",
                "Dynamic Link", "Table", "Table MultiSelect", "Attach", "Attach Image", "Image"}
SAFE_PROPS = {"label": "Data", "placeholder": "Data", "description": "Text",
              "bold": "Check", "in_list_view": "Check", "in_standard_filter": "Check"}
READ_FIELDS = {
    "Custom Field": {"name", "dt", "fieldname", "label", "fieldtype", "options", "insert_after",
                     "description", "placeholder", "reqd", "hidden", "read_only", "permlevel",
                     "fetch_from", "is_system_generated"},
    "Property Setter": {"name", "doc_type", "doctype_or_field", "field_name", "property",
                        "property_type", "value", "is_system_generated"},
    "CRM Fields Layout": {"name", "dt", "type", "layout"},
    "CRM View Settings": {"name", "dt", "label", "type", "route_name", "public", "is_standard",
                          "is_default", "columns", "rows", "filters", "order_by", "load_default_columns"},
    "CRM Dashboard": {"name", "title", "private", "layout"},
}
SCOPES = {"Custom Field": "dt", "Property Setter": "doc_type", "CRM Fields Layout": "dt",
          "CRM View Settings": "dt"}
ROUTES = {"CRM Lead": "Leads", "CRM Deal": "Deals", "Contact": "Contacts",
          "CRM Organization": "Organizations"}
SYSTEM_ROWS = {"name", "modified", "creation", "owner", "modified_by", "_assign", "_liked_by", "_seen"}
CHART_TYPES = {
    "total_leads": "number_chart", "ongoing_deals": "number_chart", "won_deals": "number_chart",
    "average_won_deal_value": "number_chart", "average_deal_value": "number_chart",
    "average_time_to_close_a_lead": "number_chart", "average_time_to_close_a_deal": "number_chart",
    "spacer": "spacer", "sales_trend": "axis_chart", "forecasted_revenue": "axis_chart",
    "funnel_conversion": "axis_chart", "deals_by_stage_donut": "donut_chart",
    "lost_deal_reasons": "axis_chart", "leads_by_source": "donut_chart", "deals_by_source": "donut_chart",
    "deals_by_territory": "axis_chart", "deals_by_salesperson": "axis_chart",
}
FILTER_FIELDS = {"status", "territory", "industry", "custom_relationship_type", "source"}


def deny():
    from crm.mcp_guard import deny as main_deny
    main_deny()


def require_role():
    from crm.mcp_guard import require_mcp_role
    return require_mcp_role(DESIGN_ROLE)


def actor():
    return frappe.session.user


def approved_creator(user):
    from crm.mcp_guard import APPROVED_MCP_USERS
    return user in APPROVED_MCP_USERS



def checked_text(value, maximum=200, empty=False, multiline=False):
    if not isinstance(value, str) or len(value) > maximum or (not empty and not value.strip()):
        deny()
    if any(ord(c) < 32 and not (multiline and c in "\n\r\t") for c in value) or any(c in value for c in "<>"):
        deny()
    return value


def flag(value):
    if type(value) not in (int, bool) or value not in (0, 1):
        deny()
    return cint(value)


def strict_json(value, expected, max_bytes=64000):
    if not isinstance(value, str) or not value or len(value) > max_bytes:
        deny()
    def pairs(items):
        out = {}
        for key, val in items:
            if key in out:
                deny()
            out[key] = val
        return out
    def bad_constant(_):
        deny()
    try:
        if len(value.encode("utf-8")) > max_bytes:
            deny()
        result = json.loads(value, object_pairs_hook=pairs, parse_constant=bad_constant)
    except (ValueError, RecursionError, UnicodeError):
        deny()
    if not isinstance(result, expected):
        deny()
    return result


def fields_for(dt):
    return {f.fieldname: f for f in frappe.get_meta(dt).fields if f.fieldname}


def safe_field(dt, name, structural=False):
    if not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]{0,139}", name):
        deny()
    f = fields_for(dt).get(name)
    if not f or cint(f.get("permlevel") or 0) or cint(f.get("hidden") or 0):
        deny()
    if f.get("fieldtype") in UNSAFE_TYPES or (not structural and f.get("fieldtype") in STRUCTURAL):
        deny()
    if re.search(r"password|secret|token|api_key|credential", name, re.I):
        deny()
    return f


def name_arg(value):
    if type(value) is int and value > 0:
        return str(value)
    if not isinstance(value, str) or not value.strip() or len(value) > 140:
        deny()
    return value


def target_ok(config_type, dt):
    allowed = LAYOUT_TARGETS if config_type == "CRM Fields Layout" else (
        VIEW_TARGETS if config_type == "CRM View Settings" else TARGETS)
    if not isinstance(dt, str) or dt not in allowed:
        deny()


def readable(config_type, doc):
    if config_type in SCOPES:
        target_ok(config_type, doc.get(SCOPES[config_type]))
    if config_type == "CRM View Settings":
        if not cint(doc.get("public") or 0) and doc.get("user") != actor():
            deny()
    elif config_type == "CRM Dashboard":
        if cint(doc.get("private") or 0) and doc.get("user") != actor():
            deny()
    doc.check_permission("read")


def read_filters(dt, filters):
    if not isinstance(filters, dict):
        deny()
    if dt == "CRM Dashboard":
        if filters not in ({"private": 0}, {"private": 1, "user": actor()}):
            deny()
        return
    scope = SCOPES[dt]
    target_ok(dt, filters.get(scope))
    if dt == "CRM View Settings":
        if filters not in ({scope: filters[scope], "public": 1},
                           {scope: filters[scope], "user": actor()}):
            deny()
    elif set(filters) != {scope}:
        deny()


def validate_read(tool, arguments):
    require_role()
    dt = arguments.get("doctype")
    if dt not in DESIGN_TYPES:
        deny()
    if tool == "get_doctype_schema":
        if set(arguments) != {"doctype"}:
            deny()
        return
    if tool == "get_document":
        if set(arguments) != {"doctype", "name"}:
            deny()
        readable(dt, frappe.get_doc(dt, name_arg(arguments["name"])))
        return
    if tool not in {"count_documents", "list_documents"}:
        deny()
    read_filters(dt, arguments.get("filters"))
    if tool == "count_documents":
        if set(arguments) != {"doctype", "filters"}:
            deny()
        return
    if set(arguments) - {"doctype", "filters", "fields", "limit", "start", "order_by"}:
        deny()
    fields = arguments.get("fields")
    if not isinstance(fields, list) or not fields or any(
        not isinstance(f, str) or f not in READ_FIELDS[dt] for f in fields
    ):
        deny()
    limit, start = arguments.get("limit", 20), arguments.get("start", 0)
    if type(limit) is not int or not 1 <= limit <= 100 or type(start) is not int or not 0 <= start <= 10000:
        deny()
    if arguments.get("order_by") not in (None, "name asc", "name desc"):
        deny()


def validate_new_field(data):
    required = {"dt", "fieldname", "label", "fieldtype", "insert_after"}
    if not required <= set(data) or set(data) - required - {"options", "description", "placeholder"}:
        deny()
    dt = data["dt"]
    target_ok("Custom Field", dt)
    name = data["fieldname"]
    if not isinstance(name, str) or not re.fullmatch(r"custom_haight_ai_[a-z][a-z0-9_]{0,46}", name):
        deny()
    if re.search(r"password|secret|token|api_key|credential", name, re.I):
        deny()
    if len(fields_for(dt)) >= 300:
        deny()
    if name in fields_for(dt) or frappe.db.exists("Custom Field", {"dt": dt, "fieldname": name}):
        deny()
    checked_text(data["label"], 100)
    safe_field(dt, data["insert_after"], structural=True)
    typ = data["fieldtype"]
    if not isinstance(typ, str) or typ not in FIELD_TYPES:
        deny()
    validate_options(typ, data.get("options"))
    for k in ("description", "placeholder"):
        if k in data:
            checked_text(data[k], 500, empty=True)


def validate_options(typ, options):
    if typ == "Link":
        if not isinstance(options, str) or options not in LINK_TARGETS:
            deny()
    elif typ == "Select":
        if not isinstance(options, str) or len(options) > 2000:
            deny()
        values = options.split("\n")
        if not 1 <= len(values) <= 30 or len(values) != len(set(values)):
            deny()
        for v in values:
            checked_text(v, 100)
    elif typ == "Data":
        if options not in (None, "", "Email", "URL", "Phone"):
            deny()
    elif options not in (None, ""):
        deny()


def dynamic_field(dt, name):
    """Only fields created by this integration using the protected prefix."""
    if dt not in TARGETS or not isinstance(name, str) or not name.startswith(FIELD_PREFIX):
        deny()
    cfname = frappe.db.exists("Custom Field", {"dt": dt, "fieldname": name})
    if not cfname:
        deny()
    cf = frappe.get_doc("Custom Field", cfname)
    if not approved_creator(cf.get("owner")):
        deny()
    effective = safe_field(dt, name)
    typ = cf.get("fieldtype")
    if (typ not in FIELD_TYPES or typ != effective.get("fieldtype")
            or (cf.get("options") or "") != (effective.get("options") or "")):
        deny()
    for field in ("reqd", "read_only", "hidden", "permlevel", "is_virtual", "ignore_user_permissions",
                  "ignore_xss_filter", "unique", "mask", "set_only_once"):
        if cint(cf.get(field) or 0) or cint(effective.get(field) or 0):
            deny()
    for field in ("fetch_from", "depends_on", "mandatory_depends_on", "read_only_depends_on", "default", "link_filters", "collapsible_depends_on"):
        if cf.get(field) or effective.get(field):
            deny()
    validate_options(typ, cf.get("options"))
    return cf


def validate_dynamic_value(dt, name, value):
    cf = dynamic_field(dt, name)
    typ = cf.get("fieldtype")
    if value is None:
        return
    if typ == "Check":
        flag(value)
    elif typ == "Int":
        if type(value) is not int or not -2147483648 <= value <= 2147483647:
            deny()
    elif typ == "Float":
        if type(value) not in (int, float) or not math.isfinite(value) or abs(value) > 1e12:
            deny()
    elif typ == "Date":
        if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
            deny()
        try:
            date.fromisoformat(value)
        except ValueError:
            deny()
    elif typ == "Select":
        if not isinstance(value, str) or value not in cf.get("options").split("\n"):
            deny()
    elif typ == "Link":
        from crm.mcp_guard import require_link
        require_link(cf.get("options"), value)
    else:
        checked_text(value, 140 if typ == "Data" else 10000, empty=True, multiline=typ != "Data")
        if typ == "Data" and cf.get("options") == "URL" and value:
            try:
                parsed = urlsplit(value)
                if (parsed.scheme not in {"https", "http"} or not parsed.hostname
                        or parsed.username or parsed.password or any(c.isspace() for c in value)):
                    deny()
            except ValueError:
                deny()


def validate_property(data, existing):
    if existing is None:
        required = {"doc_type", "doctype_or_field", "field_name", "property", "property_type", "value"}
        if set(data) != required:
            deny()
        doc = data
    else:
        if set(data) != {"value"}:
            deny()
        doc = existing
    dt = doc.get("doc_type")
    target_ok("Property Setter", dt)
    prop, field = doc.get("property"), doc.get("field_name")
    if prop == "field_order":
        # Existing order only: no deletion of fields, only reordering/additions.
        if (existing is None or doc.get("doctype_or_field") != "DocType" or field
                or doc.get("row_name") or doc.get("property_type") != "Data"):
            deny()
        old = strict_json(doc.get("value"), list)
        new = strict_json(data["value"], list)
        if any(not isinstance(v, str) for v in old + new) or len(new) > 400:
            deny()
        if len(new) != len(set(new)) or not set(old) <= set(new):
            deny()
        meta = fields_for(dt)
        if any(v not in meta for v in new):
            deny()
        for v in set(new) - set(old):
            safe_field(dt, v, structural=True)
        return
    if (not isinstance(prop, str) or prop not in SAFE_PROPS
            or doc.get("doctype_or_field") != "DocField" or doc.get("property_type") != SAFE_PROPS[prop]):
        deny()
    safe_field(dt, field, structural=True)
    value = data["value"]
    if SAFE_PROPS[prop] == "Check":
        if value not in ("0", "1"):
            deny()
    else:
        checked_text(value, 500 if prop == "description" else 140, empty=prop != "label")
    if existing is None:
        # Native Property Setter.validate removes matching older rows. Refuse
        # any known match so an existing rule is updated, not recreated.
        if frappe.db.exists("Property Setter", {"doc_type": dt, "property": prop,
                            "field_name": field, "doctype_or_field": "DocField"}):
            deny()
    elif existing.get("row_name") or cint(existing.get("is_system_generated") or 0):
        deny()


def layout_nodes(raw, dt, kind, previous=None):
    if kind not in {"Quick Entry", "Side Panel", "Data Fields"}:
        deny()
    if not isinstance(raw, list) or not 1 <= len(raw) <= 40:
        deny()
    tabs = all(isinstance(n, dict) and "sections" in n for n in raw)
    if kind == "Side Panel" and tabs:
        deny()
    if any(isinstance(n, dict) and "sections" in n for n in raw) != tabs:
        deny()
    nodes, refs = {}, []
    old_nodes, old_refs = previous or ({}, [])
    old_fields = set(old_refs)

    def visit(node, level):
        if not isinstance(node, dict):
            deny()
        name = node.get("name")
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", name) or name in nodes:
            deny()
        nodes[name] = node
        common = {"name", "label"}
        extras = {"opened", "hideBorder", "hideLabel", "editingLabel", "hidden",
                  "editable", "showEditButton", "visible"}
        key = {"tab": "sections", "section": "columns", "column": "fields"}[level]
        allowed = common | {key} | (extras if level != "column" else set())
        if level == "section":
            allowed |= {"contacts"}
        if set(node) - allowed:
            deny()
        if "label" in node:
            checked_text(node["label"], 140, empty=True)
        for k in extras & set(node):
            if k == "visible":
                if type(node[k]) is not int or not 0 <= node[k] <= 200:
                    deny()
            elif type(node[k]) is not bool:
                deny()
        if "contacts" in node:
            if dt != "CRM Deal" or kind != "Side Panel" or name != "contacts_section" or node["contacts"] != [] or key in node:
                deny()
            if old_nodes and old_nodes.get(name) != node:
                deny()
            return
        if key not in node or not isinstance(node[key], list):
            deny()
        if level == "column":
            if len(node[key]) > 200:
                deny()
            for f in node[key]:
                if not isinstance(f, str):
                    deny()
                if previous is not None and f not in old_fields:
                    safe_field(dt, f)
                elif f not in fields_for(dt):
                    deny()
                refs.append(f)
        else:
            if len(node[key]) > 40:
                deny()
            for child in node[key]:
                visit(child, "section" if level == "tab" else "column")
        if previous is not None:
            old = old_nodes.get(name, {})
            for fl in ("hidden", "editable", "showEditButton"):
                if old.get(fl) != node.get(fl):
                    deny()
            if node.get("editingLabel") is True:
                deny()
    for n in raw:
        visit(n, "tab" if tabs else "section")
    if len(nodes) > 200 or len(refs) > 300:
        deny()
    return nodes, refs


def validate_layout(data, existing):
    if existing is None:
        if set(data) != {"dt", "type", "layout"}:
            deny()
        dt, kind = data["dt"], data["type"]
    else:
        if set(data) != {"layout"}:
            deny()
        dt, kind = existing.get("dt"), existing.get("type")
    target_ok("CRM Fields Layout", dt)
    raw = strict_json(data["layout"], list)
    if existing is None:
        # No shadowing an existing layout. New layouts include required inputs.
        if frappe.db.exists("CRM Fields Layout", {"dt": dt, "type": kind}):
            deny()
        old = ({}, [])
    else:
        old = layout_nodes(strict_json(existing.get("layout"), list), dt, kind)
    new = layout_nodes(raw, dt, kind, old)
    old_nodes, old_refs = old
    new_nodes, new_refs = new
    if not new_refs:
        deny()
    old_count, new_count = Counter(old_refs), Counter(new_refs)
    if any(new_count[f] < count for f, count in old_count.items()):
        deny()
    if any(count > max(1, old_count[f]) for f, count in new_count.items()):
        deny()
    # Existing protected hidden/noneditable/contacts sections cannot be moved
    # or altered internally by regrouping their child fields.
    for name, node in old_nodes.items():
        if node.get("hidden") or node.get("editable") is False or "contacts" in node or node.get("showEditButton"):
            replacement = new_nodes.get(name)
            if replacement is None:
                deny()
            if node.get("hidden") or node.get("editable") is False or "contacts" in node:
                if replacement != node:
                    deny()
            elif replacement.get("showEditButton") != node.get("showEditButton"):
                deny()
    if existing is None and kind == "Quick Entry":
        required = {f.fieldname for f in fields_for(dt).values()
                    if f.get("reqd") and not f.get("default") and not f.get("hidden")
                    and not cint(f.get("permlevel") or 0)}
        if not required <= set(new_refs):
            deny()


def validate_view(data, existing):
    base = {"label", "columns", "rows", "filters", "order_by"}
    if existing is None:
        if not {"dt", "label", "columns"} <= set(data) or set(data) - base - {"dt", "type", "public"}:
            deny()
        dt = data["dt"]
        if data.get("type", "list") != "list":
            deny()
        flag(data.get("public", 0))
    else:
        if set(data) - base:
            deny()
        dt = existing.get("dt")
        if (existing.get("owner") != actor() or cint(existing.get("is_standard") or 0)
                or existing.get("type") != "list"
                or (not cint(existing.get("public") or 0) and existing.get("user") != actor())):
            deny()
    target_ok("CRM View Settings", dt)
    if "label" in data:
        checked_text(data["label"], 100)
    if "columns" in data:
        columns = strict_json(data["columns"], list)
        if not 1 <= len(columns) <= 25:
            deny()
        seen = set()
        for col in columns:
            if not isinstance(col, dict) or set(col) - {"key", "label", "type", "width", "align", "options"} or not {"key", "label", "type"} <= set(col):
                deny()
            key = col["key"]
            if not isinstance(key, str) or key in seen:
                deny()
            seen.add(key)
            if key in {"name", "modified", "creation"}:
                typ, options = ("Datetime" if key != "name" else "Data"), None
            else:
                f = safe_field(dt, key)
                typ, options = f.get("fieldtype"), f.get("options")
            if typ not in {"Data", "Link", "Select", "Date", "Datetime", "Currency", "Int", "Float",
                           "Percent", "Check", "Small Text", "Text", "Long Text", "Phone"} or col["type"] != typ:
                deny()
            checked_text(col["label"], 140)
            if "width" in col and (not isinstance(col["width"], str) or not re.fullmatch(r"(?:[1-9][0-9]{0,2})(?:px|rem)", col["width"])):
                deny()
            if "align" in col and col["align"] not in ("left", "center", "right"):
                deny()
            if "options" in col:
                if typ == "Select":
                    opts = [{"label": v, "value": v} for v in (options or "").split("\n")]
                    if col["options"] != opts:
                        deny()
                elif col["options"] != options:
                    deny()
    if "rows" in data:
        rows = strict_json(data["rows"], list)
        if len(rows) > 80 or any(not isinstance(v, str) for v in rows) or len(rows) != len(set(rows)):
            deny()
        for key in rows:
            if key not in SYSTEM_ROWS:
                safe_field(dt, key)
    if "filters" in data:
        fs = strict_json(data["filters"], dict)
        if len(fs) > 10:
            deny()
        for key, value in fs.items():
            if key not in FILTER_FIELDS:
                deny()
            f = safe_field(dt, key)
            checked_text(value, 140)
            if f.get("fieldtype") == "Link":
                from crm.mcp_guard import require_link
                if f.get("options") not in LINK_TARGETS | {"CRM Lead Source"}:
                    deny()
                require_link(f.get("options"), value)
            elif f.get("fieldtype") == "Select" and value not in (f.get("options") or "").split("\n"):
                deny()
    if "order_by" in data:
        order = data["order_by"]
        if not isinstance(order, str):
            deny()
        match = re.fullmatch(r"([a-zA-Z_][a-zA-Z0-9_]*) (asc|desc)", order)
        if not match:
            deny()
        if match[1] not in {"name", "modified", "creation"}:
            safe_field(dt, match[1])


def dashboard_layout(value):
    layout = strict_json(value, list)
    if not 1 <= len(layout) <= len(CHART_TYPES):
        deny()
    names = set()
    for item in layout:
        if not isinstance(item, dict) or set(item) - {"name", "type", "tooltip", "layout"} or not {"name", "type", "layout"} <= set(item):
            deny()
        name = item["name"]
        if not isinstance(name, str) or name not in CHART_TYPES or name in names or item["type"] != CHART_TYPES[name]:
            deny()
        names.add(name)
        if "tooltip" in item:
            checked_text(item["tooltip"], 300, empty=True)
        geo = item["layout"]
        if not isinstance(geo, dict) or set(geo) != {"x", "y", "w", "h", "i"} or geo["i"] != name:
            deny()
        if any(type(geo[k]) is not int for k in ("x", "y", "w", "h")):
            deny()
        if not (0 <= geo["x"] < 20 and 1 <= geo["w"] <= 20 - geo["x"]
                and 0 <= geo["y"] <= 200 and 1 <= geo["h"] <= 40):
            deny()


def validate_dashboard(data, existing):
    if existing is None:
        if not {"title", "layout"} <= set(data) or set(data) - {"title", "layout", "private"}:
            deny()
        title = checked_text(data["title"], 100)
        if frappe.db.exists("CRM Dashboard", title):
            deny()
        flag(data.get("private", 1))
    else:
        if set(data) != {"layout"}:
            deny()
        if cint(existing.get("private") or 0):
            if existing.get("owner") != actor() or existing.get("user") != actor():
                deny()
        elif existing.name != "Manager Dashboard" and existing.get("owner") != actor():
            deny()
    dashboard_layout(data["layout"])


def validate_write(tool, args):
    require_role()
    dt, data = args["doctype"], args["data"]
    if dt not in DESIGN_TYPES or not isinstance(data, dict) or not data:
        deny()
    create = tool == "create_document"
    existing = None
    if create:
        if not frappe.has_permission(dt, ptype="create"):
            deny()
    else:
        existing = frappe.get_doc(dt, name_arg(args.get("name")))
        readable(dt, existing)
        existing.check_permission("write")
    if dt == "Custom Field":
        if not create:
            deny()
        validate_new_field(data)
    elif dt == "Property Setter":
        validate_property(data, existing)
    elif dt == "CRM Fields Layout":
        validate_layout(data, existing)
    elif dt == "CRM View Settings":
        validate_view(data, existing)
    elif dt == "CRM Dashboard":
        validate_dashboard(data, existing)


def view_data(data, existing=None):
    """Restore native default rows; never trust a caller-supplied user/route."""
    from crm.fcrm.doctype.crm_view_settings.crm_view_settings import sync_default_rows
    out = dict(data)
    dt = existing.get("dt") if existing else data["dt"]
    if existing is None:
        public = flag(data.get("public", 0))
        out.update({"type": "list", "user": "" if public else actor(), "public": public,
                    "is_standard": 0, "is_default": 0, "pinned": 0,
                    "route_name": ROUTES[dt], "load_default_columns": 0,
                    "filters": data.get("filters", "{}"), "order_by": data.get("order_by", "modified desc")})
    if existing is None or "rows" in data or "columns" in data:
        cols = strict_json(data.get("columns", existing.get("columns") if existing else "[]"), list)
        rows = strict_json(data.get("rows", "[]"), list)
        if existing and "rows" not in data:
            rows = strict_json(existing.get("rows") or "[]", list)
        defaults = sync_default_rows(dt) or []
        if not isinstance(defaults, list) or any(not isinstance(x, str) for x in defaults):
            deny()
        out["rows"] = json.dumps(list(dict.fromkeys(["name"] + rows + [c["key"] for c in cols] + defaults)))
    return out


def prepare_create(dt, data):
    if dt == "CRM View Settings":
        return view_data(data)
    if dt == "CRM Dashboard":
        private = flag(data.get("private", 1))
        return {**data, "private": private, "user": actor() if private else ""}
    if dt == "Custom Field":
        # Explicit non-destructive defaults, not user-controlled metadata.
        return {**data, "reqd": 0, "read_only": 0, "hidden": 0, "permlevel": 0,
                "unique": 0, "is_virtual": 0, "ignore_user_permissions": 0,
                "ignore_xss_filter": 0, "is_system_generated": 0}
    return data


def prepare_update(dt, name, data):
    return view_data(data, frappe.get_doc(dt, name_arg(name))) if dt == "CRM View Settings" else data


def project(dt, result):
    """Expose only the config fields needed to design, not internal metadata."""
    if dt not in DESIGN_TYPES or not isinstance(result, dict):
        deny()
    return {key: value for key, value in result.items() if key in READ_FIELDS[dt]}
