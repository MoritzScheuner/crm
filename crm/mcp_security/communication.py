"""Historical email archival. No sendmail, no RPC exposure, no generic Communication writes."""
from contextvars import ContextVar
from datetime import datetime, timezone, timedelta
from html import escape
from hashlib import sha256
import json
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
import re
import frappe
from frappe.utils import cint, get_system_timezone
from frappe.model.document import Document
from .diagnostics import deny
from .relationships import require_link

IMPORT_FIELD = "custom_haight_mcp_import_id"
ENABLE_KEY = "haight_mcp_historical_email_enabled"
REVIEW_KEY = "haight_mcp_reviewed_communication_scripts"
HOOK_KEY = "haight_mcp_reviewed_communication_hooks"
SCRIPT_GATE = 'and not doc.get("custom_haight_mcp_import_id")'
READ_FIELDS = {"name","subject","sender","recipients","cc","content","communication_medium",
               "communication_date","sent_or_received","reference_doctype","reference_name",
               "communication_type","status","message_id",IMPORT_FIELD}
REFERENCE_TYPES = {"CRM Deal","CRM Lead","Contact","CRM Organization"}
REQUIRED = {"import_mode","reference_doctype","reference_name","communication_medium",
            "sent_or_received","original_datetime","subject","sender","recipients","body_text",
            "internet_message_id"}
OPTIONAL = {"cc"}
EMAIL = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?\.[A-Za-z0-9-]{2,63}", re.ASCII)
MESSAGE_ID = re.compile(r"[^\s<>@\x00-\x1f\x7f]+@[^\s<>@\x00-\x1f\x7f]+",re.ASCII)
ACTIVE_DOC = ContextVar("haight_mcp_historical_communication", default=None)

def _role():
    from crm.mcp_guard import require_mcp_role, WRITE_ROLE
    return require_mcp_role(WRITE_ROLE)

def _bad():
    deny("EMAIL_IMPORT_VALIDATION")

def _field(meta, name):
    return next((x for x in meta.fields if x.get("fieldname")==name),None)

def _script_inventory():
    rows=frappe.get_all("Server Script",filters={"reference_doctype":"Communication",
        "script_type":"DocType Event","disabled":0},fields=["name","script","doctype_event"],limit_page_length=101)
    if len(rows)>100:
        deny("EMAIL_IMPORT_DISABLED")
    result={}
    for row in rows:
        name,script,event=row.get("name"),row.get("script"),row.get("doctype_event")
        if not isinstance(name,str) or not isinstance(script,str) or not isinstance(event,str) or name in result:
            deny("EMAIL_IMPORT_DISABLED")
        if name=="Haight - Email Automation" and (event!="After Insert" or SCRIPT_GATE not in script):
            deny("EMAIL_IMPORT_DISABLED")
        result[name]={"event":event,"sha256":sha256(script.encode("utf-8")).hexdigest()}
    return result

def _has_unique_index():
    # MariaDB fixed-table metadata read. Never use user-provided SQL.
    try:
        rows=frappe.db.sql("SHOW INDEX FROM `tabCommunication`",as_dict=True)
        indexes={}
        for row in rows:
            indexes.setdefault(row["Key_name"],[]).append(row)
        return any(len(items)==1 and items[0]["Column_name"]==IMPORT_FIELD
                   and int(items[0]["Non_unique"])==0 and not items[0].get("Sub_part")
                   for items in indexes.values())
    except Exception:
        return False

def hook_inventory():
    """Configuration snapshot, not an audit of the actual hook implementations."""
    result={}
    for hook in ("doc_events","extend_doctype_class","override_doctype_class"):
        values=frappe.get_hooks(hook) or {}
        result[hook]={key:values[key] for key in ("*","Communication") if key in values}
    return result

def hook_digest():
    return sha256(json.dumps(hook_inventory(),sort_keys=True,separators=(",",":")).encode()).hexdigest()

def prerequisites():
    if frappe.conf.get(ENABLE_KEY) is not True:
        deny("EMAIL_IMPORT_DISABLED")
    meta=frappe.get_meta("Communication")
    f=_field(meta,IMPORT_FIELD)
    if (not f or f.get("fieldtype")!="Data" or not cint(f.get("unique") or 0)
            or not cint(f.get("read_only") or 0) or not cint(f.get("hidden") or 0)):
        deny("EMAIL_IMPORT_DISABLED")
    if _script_inventory()!=frappe.conf.get(REVIEW_KEY) or not _has_unique_index():
        deny("EMAIL_IMPORT_DISABLED")
    if hook_digest()!=frappe.conf.get(HOOK_KEY):
        deny("EMAIL_IMPORT_DISABLED")
    # Reject active event notifications/webhooks for Communication. Other app
    # hooks must be inspected and approved before setting the site configuration.
    if (frappe.db.exists("Notification", {"document_type":"Communication","enabled":1})
            or frappe.db.exists("Webhook", {"webhook_doctype":"Communication","enabled":1})):
        deny("EMAIL_IMPORT_DISABLED")
    # Use ordinary native Communication create permission, not ignore_permissions.
    if not frappe.has_permission("Communication",ptype="create"):
        deny("DOCUMENT_PERMISSION_DENIED")

def address(value):
    if (not isinstance(value,str) or len(value)>254 or not EMAIL.fullmatch(value)
            or ".." in value or value.split("@")[0].startswith(".") or value.split("@")[0].endswith(".")):
        _bad()
    local,domain=value.rsplit("@",1)
    if len(local)>64 or any(not part or part.startswith("-") or part.endswith("-") for part in domain.split(".")):
        _bad()
    return local+"@"+domain.lower()

def addresses(values,required=False):
    if not isinstance(values,list) or len(values)>50 or (required and not values):
        _bad()
    result=[address(x) for x in values]
    if len({x.lower() for x in result})!=len(result):
        _bad()
    return ", ".join(result)

def clean_text(value,maxlen,multiline=False):
    if not isinstance(value,str) or not value.strip() or len(value)>maxlen:
        _bad()
    if any((ord(c)<32 and not (multiline and c in "\t\r\n")) or ord(c)==127 for c in value):
        _bad()
    return value

def canonical_message_id(value):
    if not isinstance(value,str) or len(value)>512:
        _bad()
    value=value.strip()
    if value.startswith("<") and value.endswith(">"):
        value=value[1:-1]
    if not MESSAGE_ID.fullmatch(value) or any(ord(c)>126 for c in value):
        _bad()
    # RFC message identifier is opaque; preserve case for local part.
    lhs,rhs=value.rsplit("@",1)
    return lhs+"@"+rhs.lower()

def original_date(value):
    if not isinstance(value,str) or len(value)>40 or "T" not in value:
        _bad()
    try:
        parsed=datetime.fromisoformat(value.replace("Z","+00:00"))
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            _bad()
        if parsed.astimezone(timezone.utc)>datetime.now(timezone.utc)+timedelta(minutes=5) or parsed.year<1970:
            _bad()
        return parsed.astimezone(ZoneInfo(get_system_timezone())).replace(tzinfo=None)
    except (ValueError,TypeError,OverflowError,ZoneInfoNotFoundError):
        _bad()

def validate_import(data):
    actor=_role()
    prerequisites()
    if not isinstance(data,dict) or not REQUIRED<=set(data) or set(data)-REQUIRED-OPTIONAL:
        _bad()
    if (data["import_mode"]!="historical_email" or data["reference_doctype"]!="CRM Deal"
            or data["communication_medium"]!="Email" or data["sent_or_received"] not in ("Sent","Received")):
        _bad()
    deal=require_link("CRM Deal",data["reference_name"],"write")
    deal.check_permission("read")
    msg=canonical_message_id(data["internet_message_id"])
    plain=clean_text(data["body_text"],100000,True).replace("\r\n","\n").replace("\r","\n")
    subject=clean_text(data["subject"],500)
    # Plain text rendered as inert HTML: no scripts, external images, or active markup.
    html="<div>"+escape(plain).replace("\n","<br>")+"</div>"
    prepared={"doctype":"Communication","communication_type":"Communication","communication_medium":"Email",
        "reference_doctype":"CRM Deal","reference_name":deal.name,"sent_or_received":data["sent_or_received"],
        "communication_date":original_date(data["original_datetime"]),"subject":subject,
        "sender":address(data["sender"]),"recipients":addresses(data["recipients"],True),
        "cc":addresses(data.get("cc",[])),"content":html,"text_content":plain,"status":"Linked",
        "message_id":msg,IMPORT_FIELD:sha256(("internet-message-id:"+msg).encode("ascii")).hexdigest()}
    return actor,prepared

def _in_import(doc):
    return ACTIVE_DOC.get() is doc and bool(doc.get(IMPORT_FIELD))

class HistoricalCommunicationMixin(Document):
    """Methods change behavior only for the exact server-created object in this request.
    A Desk/API-supplied marker alone never changes controller behavior.
    """
    def parse_email_for_timeline_links(self):
        if not _in_import(self):
            return super().parse_email_for_timeline_links()
    def set_timeline_links(self):
        if not _in_import(self):
            return super().set_timeline_links()
    def set_signature_in_email_content(self):
        if not _in_import(self):
            return super().set_signature_in_email_content()
    def mark_email_as_spam(self):
        if not _in_import(self):
            return super().mark_email_as_spam()
    def on_update(self):
        # Historical mail must not trigger native parent update (SLA/status/etc.).
        # The standard after_insert still announces the new Communication.
        if not _in_import(self):
            return super().on_update()
    def send_email(self,*args,**kwargs):
        if _in_import(self):
            deny("EMAIL_IMPORT_INTEGRITY")
        return super().send_email(*args,**kwargs)

def _verify_controller(doc):
    for method in ("parse_email_for_timeline_links","set_timeline_links","set_signature_in_email_content",
                   "mark_email_as_spam","on_update","send_email"):
        if getattr(type(doc),method,None) is not getattr(HistoricalCommunicationMixin,method):
            deny("EMAIL_IMPORT_DISABLED")

def _same_reference(row,prepared):
    return row.get("reference_doctype")=="CRM Deal" and row.get("reference_name")==prepared["reference_name"]

def _existing(prepared, original):
    msg=prepared["message_id"]
    # Also recognize native Frappe emails already on the deal. Internal lookup must
    # never disclose another reference or unrelated message. No relinking.
    rows=frappe.get_all("Communication",filters={IMPORT_FIELD:prepared[IMPORT_FIELD]},
        fields=["name","reference_doctype","reference_name"],limit_page_length=2)
    if not rows:
        raw=original["internet_message_id"].strip().strip("<>")
        rows=frappe.get_all("Communication",filters={"message_id":["in",list({msg,"<"+msg+">",raw,"<"+raw+">"})]},
            fields=["name","reference_doctype","reference_name"],limit_page_length=2)
    if not rows:
        return None
    if len(rows)!=1 or not _same_reference(rows[0],prepared):
        deny("EMAIL_IMPORT_CONFLICT")
    existing=require_link("Communication",rows[0]["name"],"read")
    if not _same_reference(existing,prepared):
        deny("EMAIL_IMPORT_CONFLICT")
    return {"name":existing.name,"status":"already_imported","reference_name":prepared["reference_name"]}

def import_historical_email(data):
    """Internal only; no @whitelist. Called through guarded create_document."""
    actor,prepared=validate_import(data)
    old=_existing(prepared,data)
    if old:
        return old
    doc=frappe.get_doc(prepared)
    _verify_controller(doc)
    doc.flags.skip_add_signature=True
    token=ACTIVE_DOC.set(doc)
    try:
        # Normal insert and native permissions. No sender, account, owner or
        # transport flags from the caller beyond the explicitly validated payload.
        # Unique database index makes concurrent retries fail safely; caller can retry.
        doc.insert()
        stored=frappe.get_doc("Communication",doc.name)
        for k in ("reference_doctype","reference_name","communication_medium","sent_or_received",
                  "message_id","subject","sender","recipients","cc",IMPORT_FIELD):
            if (stored.get(k) or "")!=(prepared.get(k) or ""):
                deny("EMAIL_IMPORT_INTEGRITY")
        if (str(stored.get("communication_date"))!=str(prepared["communication_date"])
                or stored.get("owner")!=actor or stored.get("email_account") or stored.get("bcc")
                or stored.get("send_after") or stored.get("timeline_links") or stored.get("has_attachment")
                or stored.get("uid") or stored.get("communication_type")!="Communication" or stored.get("status")!="Linked"
                or stored.get("content")!=prepared["content"]):
            deny("EMAIL_IMPORT_INTEGRITY")
        if (frappe.db.exists("Email Queue",{"communication":stored.name})
                or frappe.db.exists("Email Flag Queue",{"communication":stored.name})):
            deny("EMAIL_IMPORT_INTEGRITY")
        return {"name":stored.name,"status":"imported","reference_name":prepared["reference_name"],
                "communication_date":str(prepared["communication_date"]),"sent_or_received":prepared["sent_or_received"]}
    finally:
        ACTIVE_DOC.reset(token)

def validate_read(tool,args):
    if tool=="get_doctype_schema":
        if set(args)!={"doctype"}: deny()
        return
    if tool=="get_document":
        if set(args)!={"doctype","name"}: deny()
        doc=require_link("Communication",args["name"])
        if doc.get("reference_doctype") not in REFERENCE_TYPES: deny()
        require_link(doc.get("reference_doctype"),doc.get("reference_name"))
        return
    if tool not in {"list_documents","count_documents"}: deny()
    filters=args.get("filters")
    if (not isinstance(filters,dict) or not {"reference_doctype","reference_name"}<=set(filters)
            or set(filters)-{"reference_doctype","reference_name","communication_medium","sent_or_received","communication_type"}
            or filters["reference_doctype"] not in REFERENCE_TYPES):
        deny()
    require_link(filters["reference_doctype"],filters["reference_name"])
    for key,allowed in (("communication_medium",("Email","Phone","Chat","Other","SMS","Visit","Meeting","Event")),
                        ("sent_or_received",("Sent","Received")),("communication_type",("Communication","Automated Message"))):
        if key in filters and filters[key] not in allowed: deny()
    if tool=="count_documents":
        if set(args)!={"doctype","filters"}: deny()
    else:
        if set(args)-{"doctype","filters","fields","limit","start","order_by"}: deny()
        fields=args.get("fields")
        if not isinstance(fields,list) or not fields or any(not isinstance(x,str) or x not in READ_FIELDS for x in fields): deny()
        if args.get("order_by") not in (None,"name asc","name desc","communication_date asc","communication_date desc"): deny()
        limit,start=args.get("limit",20),args.get("start",0)
        if type(limit) is not int or not 1<=limit<=100 or type(start) is not int or not 0<=start<=10000: deny()

def project(dt):
    return {k:v for k,v in dt.items() if k in READ_FIELDS}
