"""Permission-checked CRM links and deterministic fetched-field handling."""
import frappe
from .policy import WRITE_FIELDS, RELATIONSHIP_TYPES
from .diagnostics import deny

def require_link(doctype, name, permission="read"):
    if not isinstance(name, str) or not name.strip() or len(name) > 140:
        deny()
    try:
        doc = frappe.get_doc(doctype, name)
        doc.check_permission(permission)
    except (frappe.DoesNotExistError, frappe.PermissionError):
        deny("LINK_PERMISSION_DENIED")
    return doc


def effective_value(data, existing, field):
    return data[field] if field in data else (existing.get(field) if existing else None)


def linked_contact_organization(contact):
    return contact.get("custom_linked_organization")


def check_contact_organization(contact, organization):
    linked = linked_contact_organization(contact)
    if linked and organization and linked != organization:
        deny("LINK_ORGANIZATION_MISMATCH")


def check_fetched_values(data, source, mapping):
    # Prevent explicit contradictions; Frappe may fill omitted values.
    if not source:
        return
    for target, field in mapping.items():
        value = source.get(field)
        if target in data and value not in (None, "") and data[target] != value:
            deny("FETCHED_VALUE_CONFLICT")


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



# Explicit relationship maps must agree with effective metadata on any configured
# fetch_from. Never follow arbitrary meta paths or copy hidden/system fields.
LEAD_ORG = {"organization":"organization_name", "website":"website",
            "company_description":"company_description", "territory":"territory",
            "industry":"industry", "no_of_employees":"no_of_employees"}
LEAD_CONTACT = {"first_name":"first_name", "last_name":"last_name", "email":"email_id",
                "mobile_no":"mobile_no", "job_title":"designation"}
DEAL_ORG = {"organization_name":"organization_name", "website":"website", "territory":"territory"}

def prepare_business_data(dt, data, existing=None):
    """Hydrate only upon creation/link selection, not unrelated updates.
    Explicit conflicting input remains an error; omitted values are populated.
    Sources are permission-checked, and resulting fields pass all validations again.
    """
    result = dict(data)
    if dt == "CRM Lead" and "custom_existing_contact" in result and result["custom_existing_contact"] and not effective_value(result, existing, "custom_linked_organization") and "custom_linked_organization" not in result:
        linked = require_link("Contact",result["custom_existing_contact"]).get("custom_linked_organization")
        if linked:
            result["custom_linked_organization"]=linked
    validate_relationships(dt, result, existing)
    data=result
    mappings = []
    if dt == "CRM Lead":
        mappings = [("custom_linked_organization","CRM Organization",LEAD_ORG),
                    ("custom_existing_contact","Contact",LEAD_CONTACT)]
    elif dt == "CRM Deal":
        mappings = [("organization","CRM Organization",DEAL_ORG)]
    elif dt == "Contact":
        if "custom_linked_organization" in data and data["custom_linked_organization"]:
            org = require_link("CRM Organization",data["custom_linked_organization"])
            result.setdefault("company_name",org.name)
        return result
    for link,target,mapping in mappings:
        if existing is not None and link not in data:
            continue
        name=effective_value(data,existing,link)
        if not name:
            continue
        source=require_link(target,name)
        from .schema import field_for
        for dest,src in mapping.items():
            df=field_for(dt,dest)
            sf=field_for(target,src)
            if dest not in WRITE_FIELDS[dt] or not df or not sf:
                deny("FIELD_SCHEMA_CHANGED")
            fetch=df.get("fetch_from")
            if fetch and fetch != link+"."+src:
                deny("FIELD_SCHEMA_CHANGED")
            if any(int(sf.get(k) or 0) for k in ("permlevel","hidden","mask")):
                deny("FIELD_SCHEMA_CHANGED")
            value=source.get(src)
            if value not in (None,""):
                result.setdefault(dest,value)
    return result
