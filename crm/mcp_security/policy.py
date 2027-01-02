"""Explicit business capability policy. Schema metadata never grants rights alone."""
import re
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



MAX_IMAGE_BYTES = 1024 * 1024
MAX_IMAGE_SIDE = 2048

IMAGE_FIELDS = {
    "CRM Organization": "organization_logo",
    "Contact": "image",
}

FILE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}\.(?:png|jpg|jpeg|webp)", re.IGNORECASE)

RELATIONSHIP_TYPES = {
    "Advisor", "Customer / Prospect", "Partner", "Investor", "Other",
}
