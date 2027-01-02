"""Public errors are fixed codes, never raw values, SQL, tokens, or document names."""
import frappe

MESSAGES = {
    "FIELD_NOT_ALLOWED": "A submitted field is outside the approved business policy.",
    "FIELD_SCHEMA_CHANGED": "An approved field is missing, protected, or its type changed. Ask an administrator to review the schema.",
    "INVALID_FIELD_TYPE": "A submitted value has an invalid type or format.",
    "INVALID_SELECT_OPTION": "A submitted selection is not a valid CRM option.",
    "LINK_PERMISSION_DENIED": "A linked record is missing or not accessible.",
    "LINK_ORGANIZATION_MISMATCH": "The selected contact and organization are inconsistent.",
    "FETCHED_VALUE_CONFLICT": "A submitted value conflicts with its linked source. Omit derived fields and retry.",
    "DOCUMENT_PERMISSION_DENIED": "The requested document operation is not permitted.",
    "EMAIL_IMPORT_DISABLED": "Historical email import is not enabled or its deployment prerequisites are missing.",
    "EMAIL_IMPORT_CONFLICT": "The message is already recorded or cannot be linked safely.",
    "EMAIL_IMPORT_VALIDATION": "Invalid historical email data. Use the documented import format.",
    "EMAIL_IMPORT_INTEGRITY": "Historical import did not meet integrity checks. No success was reported.",
}
def deny(code=None):
    frappe.flags.disable_traceback = True
    message = "Haight MCP Security: Operation not permitted."
    if code in MESSAGES:
        # Logs intentionally omit request data, document names, email addresses and tokens.
        try:
            frappe.logger("haight_mcp").warning("Haight MCP denial: %s", code)
        except Exception:
            pass
        message += " [" + code + "] " + MESSAGES[code]
    frappe.throw(message, frappe.PermissionError)
