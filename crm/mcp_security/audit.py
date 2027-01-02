# Haight MCP V2 - Read-only migration audit
# No documents are created, updated or deleted.
# No emails are sent. No public API is exposed.

import ast
import inspect
import json
import textwrap

from hashlib import sha256
from datetime import datetime, timezone

import frappe


EXPECTED_HOOKS = (
    "crm.utils.on_communication_insert",
    "crm.utils.on_communication_update",
    "crm.automation.events.on_communication",
    "crm.api.email.stamp_send_time",
)

CONTROLLER_METHODS = (
    "parse_email_for_timeline_links",
    "set_timeline_links",
    "set_signature_in_email_content",
    "mark_email_as_spam",
    "on_update",
    "send_email",
)

USERS = (
    "moritz.scheuner@haight.ai",
    "ismail.baris@haight.ai",
    "sales@haight.ai",
)


def _sha(value):
    return sha256(value.encode("utf-8")).hexdigest()


def _capture(fn):
    try:
        return {
            "collected": True,
            "result": fn(),
        }
    except Exception as exc:
        return {
            "collected": False,
            "error_type": type(exc).__name__,
        }


def _emit(label, value):
    line = "HAIGHT_MCP_AUDIT " + label + " " + json.dumps(
        value,
        sort_keys=True,
        default=str,
        ensure_ascii=True,
    )

    print(line, flush=True)

    try:
        frappe.logger(
            "haight_mcp_audit",
            allow_site=True,
            with_more_info=False,
        ).warning(line)
    except Exception:
        print(
            "HAIGHT_MCP_AUDIT LOG_FILE_UNAVAILABLE",
            flush=True,
        )


def _hook_paths(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _hook_paths(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _hook_paths(item)


def _source_info(path):
    fn = frappe.get_attr(path)
    source = textwrap.dedent(inspect.getsource(fn))

    tree = ast.parse(source)
    guard_present = None

    if path in EXPECTED_HOOKS:
        guard_present = False

        if tree.body and isinstance(
            tree.body[0],
            (ast.FunctionDef, ast.AsyncFunctionDef),
        ):
            body = list(tree.body[0].body)

            # Ignore a leading function docstring.
            if (
                body
                and isinstance(body[0], ast.Expr)
                and isinstance(body[0].value, ast.Constant)
                and isinstance(body[0].value.value, str)
            ):
                body = body[1:]

            expected = ast.parse(
                'if doc.get("custom_haight_mcp_import_id"):\n'
                '    return\n'
            ).body[0]

            if body:
                guard_present = (
                    ast.dump(body[0], include_attributes=False)
                    == ast.dump(expected, include_attributes=False)
                )

    return {
        "sha256": _sha(source),
        "historical_import_early_return": guard_present,
    }


def _hook_report():
    from crm.mcp_security import communication as c

    inventory = c.hook_inventory()

    registered = sorted(
        set(
            _hook_paths(
                inventory.get("doc_events", {})
            )
        )
    )

    sources = {
        path: _capture(
            lambda path=path: _source_info(path)
        )
        for path in registered
    }

    return {
        "inventory": inventory,
        "hook_digest": c.hook_digest(),
        "expected_hooks_registered": {
            path: path in registered
            for path in EXPECTED_HOOKS
        },
        "registered_hook_sources": sources,
        "additional_event_handlers": [
            path
            for path in registered
            if path not in EXPECTED_HOOKS
        ],
    }


def _controller_report():
    from crm.mcp_security import communication as c

    # Unsaved object. No insert or save.
    doc = frappe.get_doc({
        "doctype": "Communication",
    })

    cls = type(doc)

    methods = {
        method: (
            getattr(cls, method, None)
            is getattr(
                c.HistoricalCommunicationMixin,
                method,
                None,
            )
        )
        for method in CONTROLLER_METHODS
    }

    lifecycle = {}

    for name in (
        "before_insert",
        "validate",
        "after_insert",
        "on_update",
        "on_change",
    ):
        fn = getattr(cls, name, None)

        if fn is None:
            lifecycle[name] = None
            continue

        def describe(fn=fn):
            return {
                "module": fn.__module__,
                "function": fn.__qualname__,
                "sha256": _sha(
                    textwrap.dedent(
                        inspect.getsource(fn)
                    )
                ),
            }

        lifecycle[name] = _capture(describe)

    return {
        "class_resolution_order": [
            base.__module__ + "." + base.__name__
            for base in cls.__mro__
        ],
        "historical_mixin_methods": methods,
        "all_expected_methods_active": all(
            methods.values()
        ),
        "lifecycle_methods": lifecycle,
    }


def _field_report():
    from crm.mcp_security import communication as c

    meta = frappe.get_meta("Communication")
    field = meta.get_field(c.IMPORT_FIELD)

    return {
        "exists": bool(field),
        "fieldtype": (
            field.get("fieldtype") if field else None
        ),
        "unique": bool(
            field and field.get("unique")
        ),
        "hidden": bool(
            field and field.get("hidden")
        ),
        "read_only": bool(
            field and field.get("read_only")
        ),
        "no_copy": bool(
            field and field.get("no_copy")
        ),
        "unique_database_index": c._has_unique_index(),
    }


def _script_report():
    from crm.mcp_security import communication as c

    rows = frappe.get_all(
        "Server Script",
        filters={
            "reference_doctype": "Communication",
            "script_type": "DocType Event",
            "disabled": 0,
        },
        fields=[
            "name",
            "doctype_event",
            "script",
        ],
        limit_page_length=101,
    )

    if len(rows) > 100:
        return {
            "inventory_complete": False,
            "reason": "SCRIPT_LIMIT_EXCEEDED",
        }

    inventory = {}
    gates = {}

    for row in rows:
        script = row.script or ""

        inventory[row.name] = {
            "event": row.doctype_event,
            "sha256": _sha(script),
        }

        gates[row.name] = (
            c.SCRIPT_GATE in script
        )

    return {
        "inventory_complete": True,
        "script_inventory": inventory,
        "historical_import_gate_present": gates,
    }


def _automation_report():
    return {
        "active_communication_notifications":
            frappe.db.count(
                "Notification",
                {
                    "document_type": "Communication",
                    "enabled": 1,
                },
            ),
        "active_communication_webhooks":
            frappe.db.count(
                "Webhook",
                {
                    "webhook_doctype": "Communication",
                    "enabled": 1,
                },
            ),
        "automation_flow_records":
            frappe.db.count("Automation Flow")
            if frappe.db.exists(
                "DocType", "Automation Flow"
            )
            else None,
    }


def _queue_report():
    result = {}

    for doctype in (
        "Email Queue",
        "Email Flag Queue",
    ):
        exists = bool(
            frappe.db.exists("DocType", doctype)
        )

        result[doctype] = {
            "exists": exists,
            "communication_field": (
                frappe.get_meta(doctype).has_field(
                    "communication"
                )
                if exists else False
            ),
        }

    return result


def _permission_report():
    result = {}

    for user in USERS:
        if not frappe.db.exists("User", user):
            result[user] = {
                "exists": False,
            }
            continue

        roles = frappe.get_roles(user)

        result[user] = {
            "exists": True,
            "enabled": bool(
                frappe.db.get_value(
                    "User", user, "enabled"
                )
            ),
            "haight_ai_write":
                "Haight AI Write" in roles,
            "haight_ai_design":
                "Haight AI Design" in roles,
            "native_communication_create": bool(
                frappe.has_permission(
                    "Communication",
                    ptype="create",
                    user=user,
                )
            ),
            "native_deal_read": bool(
                frappe.has_permission(
                    "CRM Deal",
                    ptype="read",
                    user=user,
                )
            ),
            "native_deal_write": bool(
                frappe.has_permission(
                    "CRM Deal",
                    ptype="write",
                    user=user,
                )
            ),
        }

    return result


def _configuration_report():
    from crm.mcp_security import communication as c

    return {
        "historical_import_enabled": (
            frappe.conf.get(c.ENABLE_KEY) is True
        ),
        "reviewed_hook_digest_configured": bool(
            frappe.conf.get(c.HOOK_KEY)
        ),
        "reviewed_script_inventory_configured": (
            c.REVIEW_KEY in frappe.conf
        ),
        "hook_digest_matches_configuration": (
            c.hook_digest()
            == frappe.conf.get(c.HOOK_KEY)
        ),
    }


def run():
    """Called internally by after_migrate only."""

    _emit("BEGIN", {
        "audit_version": "haight-mcp-v2-1",
        "timestamp_utc": datetime.now(
            timezone.utc
        ).isoformat(),
        "mode": "READ_ONLY",
    })

    checks = (
        ("INSTALLED_APPS", frappe.get_installed_apps),
        ("CONFIGURATION", _configuration_report),
        ("IMPORT_ID_FIELD", _field_report),
        ("COMMUNICATION_HOOKS", _hook_report),
        ("CONTROLLER", _controller_report),
        ("SERVER_SCRIPTS", _script_report),
        ("AUTOMATIONS", _automation_report),
        ("EMAIL_QUEUES", _queue_report),
        ("USER_PERMISSIONS", _permission_report),
    )

    failures = []

    for label, fn in checks:
        result = _capture(fn)

        if not result["collected"]:
            failures.append(label)

        _emit(label, result)

    _emit("END", {
        "status": (
            "INCOMPLETE"
            if failures
            else "COLLECTED_REVIEW_REQUIRED"
        ),
        "sections_collected": (
            len(checks) - len(failures)
        ),
        "sections_total": len(checks),
        "failed_sections": failures,
        "automatic_import_enable": False,
    })
