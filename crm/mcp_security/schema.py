"""Effective metadata is a second constraint, never an authorization grant."""
import math
from datetime import date, datetime
import frappe
from frappe.utils import cint
from .diagnostics import deny
from .relationships import require_link
from .policy import NUMERIC_FIELDS

# Explicit exceptional fields keep their existing specialized validators.
SPECIAL = {
    ("Contact", "email_ids"): "Table", ("Contact", "phone_nos"): "Table",
    ("CRM Deal", "contacts"): "Table", ("Contact", "image"): "Attach Image",
    ("CRM Organization", "organization_logo"): "Attach Image",
    ("CRM Organization", "address"): "Link", ("Contact", "address"): "Link",
    ("FCRM Note", "reference_doctype"): "Link", ("CRM Task", "reference_doctype"): "Link",
    ("FCRM Note", "reference_docname"): "Dynamic Link", ("CRM Task", "reference_docname"): "Dynamic Link",
    ("FCRM Note", "content"): "Text Editor", ("CRM Task", "description"): "Text Editor",
}
# Pin link/table semantics to the known schema, not merely an approved target.
LINK_TARGETS = {
    ("CRM Organization","currency"):"Currency",
    ("CRM Organization","territory"):"CRM Territory",
    ("CRM Organization","industry"):"CRM Industry",
    ("Contact","custom_linked_organization"):"CRM Organization",
    ("CRM Lead","custom_linked_organization"):"CRM Organization",
    ("CRM Lead","custom_existing_contact"):"Contact",
    ("CRM Lead","status"):"CRM Lead Status",
    ("CRM Deal","organization"):"CRM Organization",
    ("CRM Deal","contact"):"Contact",
    ("CRM Deal","lead"):"CRM Lead",
    ("CRM Deal","status"):"CRM Deal Status",
    ("CRM Deal","currency"):"Currency",
}
for _dt in ("CRM Lead","CRM Deal"):
    for _name,_target in {"territory":"CRM Territory","industry":"CRM Industry",
                         "source":"CRM Lead Source","lost_reason":"CRM Lost Reason"}.items():
        LINK_TARGETS[(_dt,_name)] = _target
SPECIAL_OPTIONS = {
    ("Contact","email_ids"):"Contact Email",
    ("Contact","phone_nos"):"Contact Phone",
    ("CRM Deal","contacts"):"CRM Contacts",
    ("Contact","address"):"Address",
    ("CRM Organization","address"):"Address",
    ("FCRM Note","reference_doctype"):"DocType",
    ("CRM Task","reference_doctype"):"DocType",
    ("FCRM Note","reference_docname"):"reference_doctype",
    ("CRM Task","reference_docname"):"reference_doctype",
}
TEXT_TYPES = {"Data", "Small Text", "Text", "Long Text"}
NUM_TYPES = {"Currency", "Percent", "Float", "Int"}
def field_for(dt, name):
    return next((f for f in frappe.get_meta(dt).fields if f.get("fieldname") == name), None)
def validate_business_fields(dt, data, dynamic_fields=()):
    for name,value in data.items():
        # Design guard separately verifies approved custom prefix, creator, type, metadata and options.
        if name in dynamic_fields:
            continue
        f = field_for(dt,name)
        if not f or any(cint(f.get(x) or 0) for x in ("read_only","hidden","permlevel","is_virtual","ignore_user_permissions","ignore_xss_filter","mask","set_only_once")):
            deny("FIELD_SCHEMA_CHANGED")
        typ = f.get("fieldtype")
        expected = SPECIAL.get((dt,name))
        if expected:
            if typ != expected or ((dt,name) in SPECIAL_OPTIONS and f.get("options") != SPECIAL_OPTIONS[(dt,name)]):
                deny("FIELD_SCHEMA_CHANGED")
            continue
        if (dt,name) in LINK_TARGETS and typ != "Link":
            deny("FIELD_SCHEMA_CHANGED")
        if typ == "Link":
            target = f.get("options")
            if target != LINK_TARGETS.get((dt,name)):
                deny("FIELD_SCHEMA_CHANGED")
            if value not in (None,""):
                require_link(target,value)
        elif typ == "Select":
            if value is not None and (not isinstance(value,str) or value not in (f.get("options") or "").splitlines()):
                deny("INVALID_SELECT_OPTION")
        elif typ in TEXT_TYPES:
            if value is not None and (not isinstance(value,str) or len(value)>50000):
                deny("INVALID_FIELD_TYPE")
        elif typ in NUM_TYPES:
            if name not in NUMERIC_FIELDS:
                deny("FIELD_SCHEMA_CHANGED")
            if value is not None and (type(value) not in (int,float) or not math.isfinite(value) or value<0):
                deny("INVALID_FIELD_TYPE")
        elif typ in {"Date","Datetime"}:
            if value in ("",None):
                continue
            if not isinstance(value,str):
                deny("INVALID_FIELD_TYPE")
            try:
                if typ == "Date":
                    if len(value)!=10: raise ValueError()
                    date.fromisoformat(value)
                else:
                    # Frappe naive site-local time; no silent timezone conversion.
                    if len(value)<16 or len(value)>32: raise ValueError()
                    parsed=datetime.fromisoformat(value)
                    if parsed.tzinfo is not None: raise ValueError()
            except ValueError:
                deny("INVALID_FIELD_TYPE")
        else:
            deny("FIELD_SCHEMA_CHANGED")
