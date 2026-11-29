#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
AminTech — أداة استعلام المعلمين (اختبار قراءة فقط) — واجهة tkinter، من غير أي مكتبة خارجية
تشتغل بجلسة المستخدم هو: هو بيلصق التوكن بنفسه، والأداة بتقرأ بس.
مفيش أي كتابة على موقع الوزارة، ومفيش أي تخزين للتوكن أو للبيانات على القرص.
"""

import csv
import json
import os
import platform
import re
import ssl
import subprocess
import sys
import queue
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

APP_NAME = "AminTech — أداة استعلام المعلمين"
APP_VERSION = "0.12"

# نقطة الخدمة الأساسية مأخوذة من باكدج الموقع نفسه (main.f2936e15a59047de.js).
API_BASE = "https://professopi.emis.gov.eg/api"
TEACHER_PORTAL = "https://teacher.emis.gov.eg/dashboard/employee"

# عقد البحث الفردي عن معلم بالرقم القومي (من ماكرو المستخدم نفسه، نداءين بالترتيب).

# صحيفة الأحوال: المسار والباراميتر مؤكدين من باكدج الموقع (CRevisionNew01?EmpCode=...) وردّه PDF.
SHEET_URL = API_BASE + "/Employee/CRevisionNew01?EmpCode={emp}"

FIELDS = [
    ("employeeCode", "كود الموظف", ["emp_code", "empcode", "employeecode", "employeeid"]),
    ("fullName", "الاسم بالكامل", ["emp_full_name", "fullname", "empname", "employeename"]),
    ("nationalId", "الرقم القومي", ["national_id_num", "nationalid", "nationalidnum", "nid"]),
    ("hireType", "نوع التعيين", ["hiretype", "hire_type"]),
    ("originalOrganization", "الجهة الأصلية", ["originalorganization", "org_name", "orgname"]),
    ("listJob", "الوظيفة في القائمة", ["listjob", "job_desc", "jobdesc"]),
    ("workStatus", "حالة العمل", ["workstatus", "work_status"]),
    ("birthDate", "تاريخ الميلاد", ["emp_birth_date", "birthdate", "birth_date"]),
    ("birthPlace", "محل الميلاد", ["perbirthbrch", "birthplace", "birth_place"]),
    ("maritalStatus", "الحالة الاجتماعية", ["martstatus", "maritalstatus", "marital_status"]),
    ("telephone", "تليفون", ["tel", "telephone", "phone"]),
    ("mobile", "موبايل", ["empmobile", "mobile"]),
    ("email", "البريد الإلكتروني", ["emp_email", "email"]),
    ("addressGovernorate", "المحافظة", ["addressgovernorate", "gov_name", "governorate"]),
    ("address", "العنوان", ["addressdesc", "address"]),
    ("hireDate", "تاريخ التعيين", ["emphiredate", "hiredate", "hire_date"]),
    ("startDate", "تاريخ بداية العمل", ["empstartdate", "startdate", "start_date"]),
    ("jobClass", "الدرجة الوظيفية", ["jobclassdesc", "jobclass", "job_class"]),
    ("currentJob", "الوظيفة الحالية", ["jobdesc", "currentjob", "jobtitle", "jobname"]),
    ("qualificationType", "نوع المؤهل", ["qlftypename", "qualificationtype"]),
    ("qualification", "المؤهل", ["qlfname", "qualification"]),
    ("qualificationEntity", "جهة المؤهل", ["qlfentityname", "qualificationentity"]),
]
EXTRA_FIELDS = [
    ("edaraName", "الإدارة", ["edaraname"]),
    ("gehaName", "الجهة", ["gehaname"]),
    ("qualificationDate", "تاريخ المؤهل", ["empqlfdate", "qualificationdate"]),
    ("stage", "المرحلة", ["stagescontrol", "stage"]),
    ("subject", "المادة", ["subjectcontrol", "subject"]),
]


# ---------------------------------------------------------------- مساعدات عامة

def mask(value, keep=3):
    """إخفاء أي رقم في أي رسالة تشخيص. مفيش بيانات حقيقية في اللوج."""
    if not value:
        return ""
    text = str(value)
    if len(text) <= keep * 2:
        return "•" * len(text)
    return text[:keep] + "•" * (len(text) - keep * 2) + text[-keep:]


def looks_like_jwt(token):
    return bool(re.match(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$", token or ""))


def jwt_claims(token):
    """قراءة محلية بحتة لحمولة التوكن. مفيش أي نداء شبكة."""
    if not looks_like_jwt(token):
        return None
    part = token.split(".")[1]
    part += "=" * (-len(part) % 4)
    try:
        import base64
        raw = base64.urlsafe_b64decode(part.encode("ascii"))
        return json.loads(raw.decode("utf-8"))
    except Exception:
        return None


def token_summary(token):
    token = clean_token(token)[0]
    if not token:
        return "مفيش توكن", "idle"
    if not looks_like_jwt(token):
        return "التوكن مش بالشكل المعتاد (JWT). ممكن يكون ناقص أو فيه مسافة زيادة", "warn"
    claims = jwt_claims(token)
    if not claims:
        return "التوكن شكله سليم لكن الحمولة مش مقروءة", "warn"
    exp = claims.get("exp")
    if isinstance(exp, (int, float)):
        left = int(exp - time.time())
        if left <= 0:
            return "التوكن منتهي منذ %d دقيقة" % (abs(left) // 60), "bad"
        hours, minutes = left // 3600, (left % 3600) // 60
        when = ("%d ساعة و%d دقيقة" % (hours, minutes)) if hours else ("%d دقيقة" % minutes)
        return "التوكن ساري، باقي %s" % when, "ok"
    return "التوكن مقروء، ومفيش وقت انتهاء مذكور جواه", "ok"


def validate_national_id(value):
    """تحقق شكلي فقط: 14 رقم + تاريخ ميلاد منطقي. مش حكم على صحة الرقم نفسه."""
    digits = re.sub(r"\D", "", value or "")
    if len(digits) != 14:
        return False, "الرقم القومي 14 رقم، اللي مكتوب %d" % len(digits)
    century = digits[0]
    if century not in "23":
        return False, "أول رقم في الرقم القومي لازم يكون 2 أو 3"
    year = int(digits[1:3]) + (1900 if century == "2" else 2000)
    month, day = int(digits[3:5]), int(digits[5:7])
    if not (1 <= month <= 12) or not (1 <= day <= 31):
        return False, "تاريخ الميلاد جوه الرقم غير منطقي"
    if year > datetime.now().year:
        return False, "سنة الميلاد في المستقبل"
    return True, "الشكل سليم"


def normalize_key(key):
    return re.sub(r"[^a-z0-9]", "", str(key).lower())


def walk_json(node, out, depth=0):
    """تجميع كل الأزواج (مفتاح/قيمة) من أي شكل رد، بحد عمق وعدد."""
    if depth > 8 or len(out) > 20000:
        return
    if isinstance(node, dict):
        for key, value in node.items():
            if isinstance(value, (dict, list)):
                walk_json(value, out, depth + 1)
            elif isinstance(value, str) and value[:1] in "{[" and len(value) < 200000:
                try:
                    walk_json(json.loads(value), out, depth + 1)
                except Exception:
                    out.append((normalize_key(key), value))
            else:
                out.append((normalize_key(key), value))
    elif isinstance(node, list):
        for item in node:
            walk_json(item, out, depth + 1)


def extract_fields(payload):
    """تحويل أي رد JSON لجدول الحقول. أول قيمة موجودة لكل حقل."""
    pairs = []
    walk_json(payload, pairs)
    index = {}
    for key, value in pairs:
        if key not in index and value not in (None, ""):
            index[key] = value
    rows = []
    for name, label, aliases in FIELDS + EXTRA_FIELDS:
        value = ""
        for alias in aliases:
            if normalize_key(alias) in index:
                value = index[normalize_key(alias)]
                break
        rows.append((label, name, "" if value is None else str(value)))
    return rows


EMP_KEYS = ("empcode", "employeecode", "empid", "employeeid", "empno", "employeeno", "empnumber")
SAFE_VALUE_KEYS = ("draw", "recordstotal", "recordsfiltered", "total", "totalcount", "count", "success",
                   "status", "issuccess", "haserror", "iserror")


def find_emp_code(payload):
    """كود الموظف من أي شكل: أسماء معروفة أولًا، وبعدها أي مفتاح فيه emp مع code/id/no وقيمته أرقام."""
    pairs = []
    walk_json(payload, pairs)
    for key, value in pairs:
        if key in EMP_KEYS and value not in (None, ""):
            return str(value)
    for key, value in pairs:
        if "emp" in key and any(t in key for t in ("code", "id", "no", "num")) and "national" not in key \
                and isinstance(value, (int, str)) and str(value).isdigit() and 3 <= len(str(value)) <= 9:
            return str(value)
    return ""


def structure_summary(payload, limit=500):
    """وصف شكل الرد من غير بيانات شخصية: أسماء المفاتيح وأنواعها وأطوال القوايم، وقيم رقمية/منطقية عامة بس
    (draw وrecordsTotal وغيرها) وأسماء المفاتيح اللي جوه أول عنصر في أي قايمة."""
    out = []

    def kind(v):
        if isinstance(v, dict):
            return "كائن(%d)" % len(v)
        if isinstance(v, list):
            return "قايمة(%d)" % len(v)
        if isinstance(v, bool):
            return "منطقي"
        if isinstance(v, (int, float)):
            return "رقم"
        if v is None:
            return "null"
        return "نص"

    def walk(node, path, depth):
        if depth > 3 or len(out) > 40:
            return
        if isinstance(node, dict):
            for key, value in node.items():
                label = (path + "." if path else "") + str(key)
                item = label + ":" + kind(value)
                if normalize_key(key) in SAFE_VALUE_KEYS and isinstance(value, (int, float, bool)):
                    item += "=" + str(value)
                out.append(item)
                if isinstance(value, (dict, list)):
                    walk(value, label, depth + 1)
        elif isinstance(node, list) and node:
            walk(node[0], path + "[0]", depth + 1)

    if isinstance(payload, (dict, list)):
        walk(payload, "", 0)
    else:
        out.append(kind(payload))
    text = " , ".join(out)
    return text[:limit]


def classify(status, content_type, body_bytes):
    """وصف قصير للنتيجة بدون أي بيانات."""
    ctype = (content_type or "").lower()
    head = (body_bytes or b"")[:400].lower()
    if status in (401,):
        return "رفض صلاحية (401) — التوكن مش مقبول", "bad"
    if status in (403,):
        return "ممنوع (403) — الحساب مش مسموح له بالنداء ده", "bad"
    if status in (429,):
        return "تقييد معدل (429) — لازم توقف", "bad"
    if status == 404:
        return "المسار مش موجود (404)", "warn"
    if status >= 500:
        return "خطأ في الخدمة (%d)" % status, "bad"
    if "pdf" in ctype:
        return "رد PDF (%d)" % status, "ok"
    if "json" in ctype:
        try:
            data = json.loads((body_bytes or b"").decode("utf-8", "replace"))
            if isinstance(data, list):
                return "JSON — قايمة فيها %d عنصر" % len(data), "ok"
            if isinstance(data, dict):
                return "JSON — كائن فيه %d مفتاح" % len(data), "ok"
            return "JSON", "ok"
        except Exception:
            return "JSON غير مقروء", "warn"
    if b"<html" in head or b"<!doctype" in head:
        if b"login" in head or b"microsoft" in head or b"signin" in head:
            return "صفحة دخول (التوكن مش محسوب على الخدمة)", "bad"
        return "رد HTML مش JSON", "warn"
    if status == 200:
        return "رد 200 (%s)" % (ctype or "بدون نوع"), "warn"
    return "رد %d" % status, "warn"


LAST = {"headers": {}}


def safe_snippet(payload, limit=300):
    """مقتطف من رد الخدمة بعد إخفاء أي أرقام طويلة وأي نص طويل شبه توكن. للتشخيص فقط."""
    text = (payload or b"")[:2000].decode("utf-8", "replace")
    text = re.sub(r"\s+", " ", text).strip()
    text = re.sub(r"\d{5,}", "•••", text)
    text = re.sub(r"[A-Za-z0-9_\-\.]{30,}", "•••", text)
    return text[:limit] if text else "(جسم الرد فاضي)"


def claim_info(token):
    """أسماء مفاتيح التوكن بس (من غير قيم) + قيم ed/sc لو موجودة عشان تتبعت كهيدر."""
    claims = jwt_claims(token) or {}
    names = sorted(str(k) for k in claims.keys())
    ed = sc = ""
    for k, v in claims.items():
        key = normalize_key(str(k))
        if isinstance(v, (str, int)) and str(v).isdigit() and len(str(v)) <= 12:
            if "edara" in key and not ed:
                ed = str(v)
            if ("school" in key or key in ("sc", "schoolcode")) and not sc:
                sc = str(v)
    return names, ed, sc


def claim_summary(token):
    """aud و iss (مع إخفاء أي GUID جوه iss لأنه بيشمل رقم المستأجر) والدقايق المتبقية على exp. مفيش أي حقل شخصي."""
    claims = jwt_claims(token) or {}
    parts = []
    guid = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
    aud = claims.get("aud")
    if aud is not None:
        parts.append("aud=" + (",".join(str(x) for x in aud) if isinstance(aud, list) else str(aud))[:120])
    iss = claims.get("iss")
    if iss is not None:
        parts.append("iss=" + re.sub(guid, "<GUID>", str(iss))[:120])
    exp = claims.get("exp")
    if isinstance(exp, (int, float)):
        left = int((exp - time.time()) // 60)
        parts.append("exp: باقي %d دقيقة" % left if left > 0 else "exp: منتهي من %d دقيقة" % abs(left))
    return " ; ".join(parts)


def clean_token(raw):
    """تنضيف اللصق: بيشيل المسافات والأسطر الجديدة وعلامات الاقتباس وكلمة Authorization: وبيرجّع (توكن نضيف، فيه Bearer؟)."""
    text = (raw or "").strip()
    m = re.search(r'"(?:access_?token|token|accessToken)"\s*:\s*"([^"]+)"', text, flags=re.I)
    if m:
        text = m.group(1)
    text = re.sub(r"^\s*authorization\s*:\s*", "", text, flags=re.I)
    text = text.strip().strip("\"'`").strip()
    had_bearer = bool(re.match(r"^bearer\s+", text, flags=re.I))
    text = re.sub(r"^bearer\s+", "", text, flags=re.I).strip().strip("\"'`").strip()
    text = re.sub(r"\s+", "", text)
    return text, had_bearer


def header_form(value):
    """وصف الهيدر من غير التوكن نفسه."""
    scheme = "Bearer + توكن" if value.lower().startswith("bearer ") else "توكن بس (من غير Bearer)"
    body = re.sub(r"^bearer\s+", "", value, flags=re.I)
    return "%s، طول التوكن %d حرف، %d نقطة" % (scheme, len(body), body.count("."))


def http_call(method, url, token, body=None, timeout=25, accept="application/json", extra=None):
    """نداء واحد فقط. بيرجّع (status, content_type, bytes, seconds) أو يرفع استثناء."""
    data = None
    headers = {
        "Authorization": token,
        "Accept": accept,
        "User-Agent": "AminTech-TeacherProbe/%s" % APP_VERSION,
    }
    if extra:
        headers.update(extra)
    if body is not None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    context = ssl.create_default_context()
    started = time.time()
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
            LAST["headers"] = dict(response.headers.items())
            payload = response.read()
            return response.status, response.headers.get("Content-Type", ""), payload, time.time() - started
    except urllib.error.HTTPError as error:
        payload = error.read() if hasattr(error, "read") else b""
        LAST["headers"] = dict(error.headers.items()) if error.headers else {}
        return error.code, error.headers.get("Content-Type", "") if error.headers else "", payload, time.time() - started


def open_path(path):
    try:
        if platform.system() == "Windows":
            os.startfile(path)  # noqa: S606
        elif platform.system() == "Darwin":
            subprocess.Popen(["open", path])
        else:
            subprocess.Popen(["xdg-open", path])
    except Exception:
        pass


def safe_filename(text, fallback="بدون_رقم"):
    clean = re.sub(r'[\\/:*?"<>|\x00-\x1f]', "_", (text or "").strip())
    clean = re.sub(r"\s+", "_", clean)
    return (clean or fallback)[:70]


# ------------------------------------------------------------------- المنطق (من غير واجهة)

SOURCE_NOTE = "العقد من ماكرو المستخدم"
EXIST_URL = API_BASE + "/Employee/GetExistEmployee"
SEARCH_URL = API_BASE + "/Employee/GetEmployeeByEmpFlag"
FULL_URL = API_BASE + "/Employee/GetEmployeeFullData"


def _record(title, url, status, verdict, level, seconds, payload=None):
    return {"title": title, "url": url, "source": SOURCE_NOTE, "verdict": verdict,
            "level": level, "status": str(status), "seconds": round(seconds, 2), "payload": payload}


def post_step(state, title, url, body, extra=None, try_variant=False):
    """نداء واحد. 401: مرة بالشكل التاني للهيدر، ولو لسه 401 ومعاه try_variant مرة بالهيدرز الإضافية. بيرجّع (سجل، توقف؟)."""
    core = state["core"]
    first = ("Bearer " + core) if state["bearer_first"] else core
    second = core if state["bearer_first"] else ("Bearer " + core)
    if state.get("working"):
        first, second = state["working"], None
    notes = []
    try:
        status, ctype, payload, seconds = http_call("POST", url, first, body, extra=extra)
        notes.append("الهيدر: " + header_form(first))
        info = claim_summary(core)
        if info:
            notes.append(info)
        resp_headers = dict(LAST["headers"])
        if status == 401 and second and not state.get("alt_tried"):
            state["alt_tried"] = True
            time.sleep(1.5)
            s2, c2, p2, t2 = http_call("POST", url, second, body, extra=extra)
            if s2 != 401:
                state["working"] = second
                status, ctype, payload, seconds = s2, c2, p2, t2
                notes = ["نجح الهيدر التاني: " + header_form(second)]
            else:
                notes.append("الشكل التاني برضه 401: " + header_form(second))
        if status == 401 and try_variant and not state.get("variant_tried"):
            state["variant_tried"] = True
            names, ed, sc = claim_info(core)
            vextra = {"Ty": "4", "Md": "0"}
            if ed:
                vextra["Ed"] = ed
            if sc:
                vextra["Sc"] = sc
            time.sleep(1.5)
            s3, c3, p3, t3 = http_call("POST", url, first, body, extra=dict(extra or {}, **vextra))
            notes.append("نسخة بهيدرز إضافية (%s) رجعت %d" % ("،".join(sorted(vextra.keys())), s3))
            if s3 != 401:
                state["working"] = first
                state["extra"] = vextra
                status, ctype, payload, seconds = s3, c3, p3, t3
            notes.append("مفاتيح التوكن: " + (",".join(names) if names else "غير مقروءة"))
        elif status != 401:
            state["working"] = state.get("working") or first
    except Exception as error:
        return _record(title, url, "-", "فشل الاتصال: " + type(error).__name__, "bad", 0.0), True
    verdict, level = classify(status, ctype, payload)
    if status in (401, 403):
        names_h = ",".join(sorted(k for k in LAST["headers"].keys()))
        wa = LAST["headers"].get("WWW-Authenticate", "")
        verdict += " | رد الخدمة: " + safe_snippet(payload)
        if wa:
            verdict += " | WWW-Authenticate: " + safe_snippet(wa.encode("utf-8"), 120)
    parsed = None
    if level == "ok" and "json" in (ctype or "").lower():
        try:
            parsed = json.loads(payload.decode("utf-8", "replace"))
        except Exception:
            parsed = None
    rec = _record(title, url, status, verdict, level, seconds, parsed)
    rec["title"] = title + " [" + " ؛ ".join(notes) + "]"
    return rec, status in (401, 403, 429)


def build_extra(opts):
    """هيدرز الخدمة: Ed وSc وMd وTy، وUt (توكن التطبيق) لو اتلصق. القيم من حقول المستخدم."""
    extra = {"Ty": "4"}
    for key, name in (("ed", "Ed"), ("sc", "Sc"), ("md", "Md")):
        value = re.sub(r"\s+", "", str(opts.get(key, "") or ""))
        if value:
            extra[name] = value
    ut = clean_token(opts.get("ut", ""))[0]
    if ut:
        extra["Ut"] = ut
    return extra


def search_body(ident, opts):
    def num(value):
        value = re.sub(r"\s+", "", str(value or ""))
        return int(value) if value.isdigit() else value
    return {"draw": 1, "columns": [], "order": [], "start": 0, "length": 50,
            "search": {"value": "", "regex": False}, "userType": 4,
            "EdaraCode": num(opts.get("ed")), "schoolCode": num(opts.get("sc")),
            "searchCriteria": ident}


def run_lookup(token, ident, emit, opts=None):
    """نداءين بالترتيب: بحث (GetEmployeeByEmpFlag، العقد من تسجيل المتصفح) ثم البيانات الكاملة. بيوقف عند أول 401/403/429/فشل اتصال."""
    opts = opts or {}
    core, had_bearer = clean_token(token)
    state = {"core": core, "bearer_first": had_bearer}
    extra = build_extra(opts)
    results = []
    emit("progress", "1) بحث بالرقم القومي…")
    rec, stop = post_step(state, "1) بحث بالرقم القومي", SEARCH_URL, search_body(ident, opts), extra)
    note = "هيدرز اتبعتت: " + "،".join(sorted(extra.keys()))
    rec["title"] += " [" + note + "]"
    results.append(rec)
    emit("attempt", rec)
    first = rec["payload"]
    emp = find_emp_code(first) if first is not None else ""
    if not stop and first is not None and not emp:
        rec["verdict"] += " — الرد مختلف عن المتوقع: مفيش empCode (يمكن مفيش نتيجة). شكل الرد: " + structure_summary(first)
        rec["level"] = "warn"
    full = None
    if not stop and emp:
        time.sleep(1.5)
        emit("progress", "2) البيانات الكاملة…")
        try:
            body = {"empCode": int(emp)}
        except ValueError:
            body = {"empCode": emp}
        rec2, stop = post_step(state, "2) البيانات الكاملة", FULL_URL, body, extra)
        rec2["title"] += " [Md=" + str(extra.get("Md", "-")) + " زي البحث]"
        results.append(rec2)
        emit("attempt", rec2)
        if rec2["status"] == "403" and extra.get("Md") != "0":
            # محاولة تانية واحدة بس بـMd=0 (من الماكرو)
            time.sleep(1.5)
            emit("progress", "2) إعادة بـMd=0…")
            extra2 = dict(extra)
            extra2["Md"] = "0"
            rec3, stop = post_step(state, "2) البيانات الكاملة (محاولة تانية)", FULL_URL, body, extra2)
            rec3["title"] += " [Md=0 من الماكرو]"
            results.append(rec3)
            emit("attempt", rec3)
            rec2 = rec3 if rec3["payload"] is not None else rec2
        full = rec2["payload"]
    return {"results": results, "emp_code": emp, "full": full, "first": first,
            "token": state.get("working") or token, "stopped": stop}


def merge_rows(*payloads):
    merged = None
    for payload in payloads:
        if payload is None:
            continue
        rows = extract_fields(payload)
        if merged is None:
            merged = [list(r) for r in rows]
        else:
            for old, new in zip(merged, rows):
                if not old[2] and new[2]:
                    old[2] = new[2]
    return [tuple(r) for r in (merged or [])]


def fetch_sheet(token, code, opts=None):
    """الصحيفة: GET بنفس الهيدرز (Md من الحقل). لو 403 مرة واحدة بس بـMd=0."""
    url = SHEET_URL.format(emp=urllib.parse.quote(code))
    core, had_bearer = clean_token(token)
    header = ("Bearer " + core) if had_bearer else core
    extra = build_extra(opts or {})
    notes = []
    try:
        for attempt in range(2):
            status, ctype, payload, seconds = http_call("GET", url, header, accept="application/pdf", extra=extra)
            if status == 200 and payload[:4] == b"%PDF":
                return {"ok": True, "bytes": payload, "note": "Md=" + str(extra.get("Md", "-"))}
            verdict, _ = classify(status, ctype, payload)
            if status in (401, 403):
                verdict += " | رد الخدمة: " + safe_snippet(payload)
            notes.append("Md=%s: %s" % (extra.get("Md", "-"), verdict))
            if status == 403 and attempt == 0 and extra.get("Md") != "0":
                time.sleep(1.5)
                extra = dict(extra)
                extra["Md"] = "0"
                continue
            break
        return {"ok": False, "message": " ؛ ".join(notes)}
    except Exception as error:
        return {"ok": False, "message": "فشل الاتصال: " + type(error).__name__}


# ------------------------------------------------------------------- واجهة tkinter

PALETTE = {
    "bg": "#0b1220", "card": "#121c2e", "card2": "#16233a", "line": "#22314c",
    "ink": "#e8eefc", "muted": "#93a4c3", "accent": "#2fd6b0", "accent2": "#3b82f6",
    "warn": "#f0b429", "bad": "#f87171", "ok": "#34d399",
}


def run_gui(demo=False, shot=None):
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox
    import tkinter.font as tkfont

    root = tk.Tk()
    root.title(APP_NAME + " " + APP_VERSION)
    root.configure(bg=PALETTE["bg"])
    root.geometry("1000x760")
    root.minsize(900, 700)
    families = set(tkfont.families())
    face = os.environ.get("AMIN_FONT") or ("Segoe UI" if "Segoe UI" in families else ("Tahoma" if "Tahoma" in families else ("DejaVu Sans" if "DejaVu Sans" in families else "TkDefaultFont")))
    base = (face, 10)
    bold = (face, 10, "bold")
    root.option_add("*Font", base)

    outer = tk.Canvas(root, bg=PALETTE["bg"], highlightthickness=0)
    vbar = ttk.Scrollbar(root, orient="vertical", command=outer.yview)
    outer.configure(yscrollcommand=vbar.set)
    vbar.pack(side="left", fill="y")
    outer.pack(side="right", fill="both", expand=True)
    body = tk.Frame(outer, bg=PALETTE["bg"])
    window_id = outer.create_window((0, 0), window=body, anchor="nw")
    body.bind("<Configure>", lambda e: outer.configure(scrollregion=outer.bbox("all")))
    outer.bind("<Configure>", lambda e: outer.itemconfigure(window_id, width=e.width))

    def on_wheel(event):
        delta = -1 * (event.delta // 120) if event.delta else (1 if event.num == 5 else -1)
        outer.yview_scroll(delta, "units")
    root.bind_all("<MouseWheel>", on_wheel)
    root.bind_all("<Button-4>", on_wheel)
    root.bind_all("<Button-5>", on_wheel)

    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except Exception:
        pass
    style.configure(".", background=PALETTE["bg"], foreground=PALETTE["ink"], font=base)
    style.configure("Card.TFrame", background=PALETTE["card"])
    style.configure("TLabel", background=PALETTE["card"], foreground=PALETTE["ink"])
    style.configure("Title.TLabel", background=PALETTE["bg"], font=(face, 18, "bold"))
    style.configure("Sub.TLabel", background=PALETTE["bg"], foreground=PALETTE["muted"], font=(face, 9))
    style.configure("CardTitle.TLabel", font=(face, 11, "bold"))
    style.configure("Hint.TLabel", foreground=PALETTE["muted"], font=(face, 9))
    style.configure("TButton", background=PALETTE["card2"], foreground=PALETTE["ink"], bordercolor=PALETTE["line"],
                    focusthickness=0, padding=(14, 7), font=bold)
    style.map("TButton", background=[("active", "#1d2f4d")], foreground=[("disabled", "#5b6b88")])
    style.configure("Primary.TButton", background=PALETTE["accent"], foreground="#05261f", bordercolor=PALETTE["accent"])
    style.map("Primary.TButton", background=[("active", "#57e6c6"), ("disabled", "#2a5a50")],
              foreground=[("disabled", "#0b3a31")])
    style.configure("TCheckbutton", background=PALETTE["card"], foreground=PALETTE["ink"])
    style.map("TCheckbutton", background=[("active", PALETTE["card"])])
    style.configure("Treeview", background=PALETTE["card2"], fieldbackground=PALETTE["card2"],
                    foreground=PALETTE["ink"], bordercolor=PALETTE["line"], rowheight=26)
    style.configure("Treeview.Heading", background=PALETTE["line"], foreground=PALETTE["ink"], font=bold,
                    relief="flat")
    style.map("Treeview", background=[("selected", PALETTE["accent2"])])

    def card(parent, title, hint=""):
        frame = ttk.Frame(parent, style="Card.TFrame", padding=(16, 12))
        frame.pack(fill="x", padx=18, pady=(0, 10))
        ttk.Label(frame, text=title, style="CardTitle.TLabel", anchor="e", justify="right").pack(fill="x")
        if hint:
            ttk.Label(frame, text=hint, style="Hint.TLabel", anchor="e", justify="right",
                      wraplength=900).pack(fill="x", pady=(0, 6))
        return frame

    def entry(parent, show=None):
        widget = tk.Entry(parent, bg=PALETTE["card2"], fg=PALETTE["ink"], insertbackground=PALETTE["ink"],
                          relief="flat", highlightthickness=1, highlightbackground=PALETTE["line"],
                          highlightcolor=PALETTE["accent"], justify="right", font=base, show=show or "")
        return widget

    # ---- رأس الصفحة
    ttk.Label(body, text=APP_NAME, style="Title.TLabel", anchor="e", justify="right").pack(fill="x", padx=18, pady=(14, 0))
    ttk.Label(body, text="اختبار قراءة فقط · جلسة المستخدم · توقف عند أول تقييد · إصدار " + APP_VERSION,
              style="Sub.TLabel", anchor="e", justify="right").pack(fill="x", padx=18, pady=(0, 10))

    # ---- 1) التوكن
    c1 = card(body, "١) جلسة الوزارة",
              "الصق التوكن اللي جبته بنفسك من جلستك. بيتقرأ في الذاكرة بس، ومش بيتحفظ ولا بيتكتب في أي لوج.")
    row1 = ttk.Frame(c1, style="Card.TFrame")
    row1.pack(fill="x")
    token_var = tk.StringVar()
    token_entry = entry(row1, show="•")
    token_entry.configure(textvariable=token_var)
    reveal_var = tk.BooleanVar(value=False)
    token_state = ttk.Label(c1, text="مفيش توكن", style="Hint.TLabel", anchor="e", justify="right")

    def refresh_token(*_):
        text, level = token_summary(token_var.get())
        colour = {"ok": PALETTE["ok"], "warn": PALETTE["warn"], "bad": PALETTE["bad"]}.get(level, PALETTE["muted"])
        token_state.configure(text=text, foreground=colour)

    def paste_into(var, clean=False):
        try:
            text = root.clipboard_get().strip()
        except Exception:
            text = ""
        if not text:
            messagebox.showinfo("الحافظة", "الحافظة فاضية.")
            return
        var.set(re.sub(r"\s+", "", text) if clean else text)

    def toggle_reveal():
        token_entry.configure(show="" if reveal_var.get() else "•")

    ttk.Button(row1, text="لصق من الحافظة", command=lambda: paste_into(token_var)).pack(side="right", padx=(8, 0))
    token_entry.pack(side="right", fill="x", expand=True, ipady=6)
    ttk.Button(row1, text="مسح", command=lambda: token_var.set("")).pack(side="left", padx=(8, 0))
    ttk.Checkbutton(row1, text="إظهار", variable=reveal_var, command=toggle_reveal).pack(side="left", padx=(8, 0))
    row1b = ttk.Frame(c1, style="Card.TFrame")
    row1b.pack(fill="x", pady=(8, 0))
    ut_var = tk.StringVar()
    ut_entry = entry(row1b, show="•")
    ut_entry.configure(textvariable=ut_var)
    ttk.Button(row1b, text="لصق Ut", command=lambda: paste_into(ut_var)).pack(side="right", padx=(8, 0))
    ut_entry.pack(side="right", fill="x", expand=True, ipady=6)
    ttk.Button(row1b, text="مسح", command=lambda: ut_var.set("")).pack(side="left", padx=(8, 0))
    ttk.Label(row1b, text="Ut (التوكن التاني، هيدر Ut)").pack(side="left", padx=(8, 0))
    token_state.pack(fill="x", pady=(6, 0))
    token_var.trace_add("write", refresh_token)

    # ---- 2) الاستعلام
    c2 = card(body, "٢) الاستعلام",
              "الرقم القومي. الأداة بتعمل نداءين بالترتيب (بحث ثم بيانات كاملة)، وبصبر، وبتوقف عند أول رفض أو تقييد.")
    row2 = ttk.Frame(c2, style="Card.TFrame")
    row2.pack(fill="x")
    id_var = tk.StringVar()
    id_entry = entry(row2)
    id_entry.configure(textvariable=id_var)
    run_button = ttk.Button(row2, text="نفّذ الاستعلام", style="Primary.TButton")
    ttk.Button(row2, text="لصق", command=lambda: paste_into(id_var, clean=True)).pack(side="right", padx=(8, 0))
    id_entry.pack(side="right", fill="x", expand=True, ipady=6)
    run_button.pack(side="left", padx=(8, 0))
    row2b = ttk.Frame(c2, style="Card.TFrame")
    row2b.pack(fill="x", pady=(8, 0))
    ed_var, sc_var, md_var = tk.StringVar(), tk.StringVar(), tk.StringVar(value="14")
    for label, var, width in (("كود الإدارة (Ed)", ed_var, 10), ("كود المدرسة (Sc)", sc_var, 14), ("Md", md_var, 5)):
        ttk.Label(row2b, text=label).pack(side="right", padx=(10, 4))
        e = entry(row2b)
        e.configure(textvariable=var, width=width)
        e.pack(side="right", ipady=4)
    id_hint = ttk.Label(c2, text="", style="Hint.TLabel", anchor="e", justify="right")
    id_hint.pack(fill="x", pady=(6, 0))
    sheet_var = tk.BooleanVar(value=False)
    ttk.Checkbutton(c2, text="بعد الاستعلام، جرّب تحميل صحيفة الأحوال بالكود اللي يظهر",
                    variable=sheet_var).pack(anchor="e", pady=(4, 0))

    def refresh_id(*_):
        value = id_var.get().strip()
        if not value:
            id_hint.configure(text="")
        elif value.isdigit() and len(value) == 14:
            ok, message = validate_national_id(value)
            id_hint.configure(text=("رقم قومي: " if ok else "تحقق: ") + message + " · بصمة مخفية: " + mask(value))
        else:
            id_hint.configure(text="مش رقم قومي كامل (14 رقم): " + mask(value))

    id_var.trace_add("write", refresh_id)

    # ---- 3) النتائج
    c3 = card(body, "٣) نتيجة النداءات", "كل صف بيقول النداء ومصدره والنتيجة. مفيش بيانات في اللوج.")

    def make_tree(parent, columns, widths, height):
        wrap = ttk.Frame(parent, style="Card.TFrame")
        wrap.pack(fill="x")
        tree = ttk.Treeview(wrap, columns=[c[0] for c in columns], show="headings", height=height)
        scroll = ttk.Scrollbar(wrap, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=scroll.set)
        for (cid, label), width in zip(columns, widths):
            tree.heading(cid, text=label, anchor="e")
            tree.column(cid, width=width, anchor="e", stretch=(width > 150))
        scroll.pack(side="left", fill="y")
        tree.pack(side="right", fill="x", expand=True)
        tree.tag_configure("ok", foreground=PALETTE["ok"])
        tree.tag_configure("warn", foreground=PALETTE["warn"])
        tree.tag_configure("bad", foreground=PALETTE["bad"])
        return tree

    # الأعمدة بترتيب العرض من اليمين لليسار: أول عمود في القايمة هو أقصى اليمين
    attempts = make_tree(c3, [("n", "#"), ("call", "النداء"), ("src", "المصدر"), ("res", "النتيجة"), ("sec", "الزمن (ث)")],
                         [40, 190, 170, 380, 90], 4)
    # tkinter بيرتّب الأعمدة من الشمال لليمين، فبنعكس الترتيب هنا عشان القراءة العربية
    attempts.configure(displaycolumns=("sec", "res", "src", "call", "n"))
    progress = ttk.Label(c3, text="", style="Hint.TLabel", anchor="e", justify="right")
    row3 = ttk.Frame(c3, style="Card.TFrame")
    row3.pack(fill="x", pady=(8, 0))
    progress.pack(fill="x")

    # ---- 4) الصحيفة
    c4 = card(body, "٤) صحيفة الأحوال",
              "المسار مأخوذ من كود الموقع (GET /Employee/CRevisionNew01?EmpCode=…) وردّه PDF، وما اتجربش. الكود بيتاخد من نتيجة الاستعلام أو تكتبه بنفسك.")
    row4 = ttk.Frame(c4, style="Card.TFrame")
    row4.pack(fill="x")
    emp_var = tk.StringVar()
    emp_entry = entry(row4)
    emp_entry.configure(textvariable=emp_var)
    sheet_button = ttk.Button(row4, text="تحميل صحيفة الأحوال")
    print_button = ttk.Button(row4, text="طباعة / فتح", state="disabled")
    ttk.Label(row4, text="كود الموظف").pack(side="right", padx=(8, 0))
    emp_entry.pack(side="right", fill="x", expand=True, ipady=6)
    sheet_button.pack(side="left", padx=(8, 0))
    print_button.pack(side="left", padx=(8, 0))
    sheet_state = ttk.Label(c4, text="", style="Hint.TLabel", anchor="e", justify="right", wraplength=900)
    sheet_state.pack(fill="x", pady=(6, 0))

    # ---- 5) الحقول
    c5 = card(body, "٥) حقول التصدير", "الحقول بتتقرأ من أي رد JSON يرجع. اللي مش موجود بيفضل فاضي، مش بيتخمّن.")
    fields = make_tree(c5, [("label", "الحقل"), ("key", "المفتاح"), ("value", "القيمة")], [200, 200, 450], 7)
    fields.configure(displaycolumns=("value", "key", "label"))
    row5 = ttk.Frame(c5, style="Card.TFrame")
    row5.pack(fill="x", pady=(8, 0))

    foot = ttk.Label(body, text="قراءة فقط · مفيش كتابة على موقع الوزارة · مفيش تخزين للتوكن أو للبيانات · توقف فوري عند أي تقييد أو تحدي",
                     style="Sub.TLabel", anchor="center", justify="center")
    foot.pack(fill="x", pady=(0, 10))

    events = queue.Queue()
    ui = {"busy": False, "pdf": ""}

    def cell_text(tree, row, index):
        return tree.set(row, tree["columns"][index])

    def add_attempt(rec):
        n = len(attempts.get_children()) + 1
        attempts.insert("", "end", values=(n, rec["title"], rec["source"], rec["verdict"],
                                           ("%.2f" % rec["seconds"]) if rec["seconds"] else "-"),
                        tags=(rec["level"],))

    def fill_fields(rows):
        fields.delete(*fields.get_children())
        for label, key, value in rows:
            fields.insert("", "end", values=(label, key, value))

    def set_busy(flag):
        ui["busy"] = flag
        state = "disabled" if flag else "normal"
        run_button.configure(state=state)
        sheet_button.configure(state=state)

    def current_opts():
        return {"ut": ut_var.get(), "ed": ed_var.get(), "sc": sc_var.get(), "md": md_var.get()}

    def start_lookup():
        token = token_var.get().strip()
        ident = re.sub(r"\s+", "", id_var.get())
        if not token:
            messagebox.showwarning("ناقص توكن", "الصق التوكن الأول.")
            return
        if not ident:
            messagebox.showwarning("ناقص رقم", "اكتب الرقم القومي.")
            return
        opts = current_opts()
        if not opts["ut"].strip():
            if not messagebox.askyesno("Ut ناقص", "حقل Ut فاضي. الخدمة على الأغلب هترفض من غيره. تكمل؟"):
                return
        attempts.delete(*attempts.get_children())
        fields.delete(*fields.get_children())
        sheet_state.configure(text="")
        set_busy(True)

        def work():
            try:
                out = run_lookup(token, ident, lambda kind, data: events.put((kind, data)), opts)
            except Exception as error:
                out = {"error": type(error).__name__}
            events.put(("lookup_done", out))
        threading.Thread(target=work, daemon=True).start()

    def start_sheet(code=None, token=None):
        code = (code or emp_var.get()).strip()
        token = token or token_var.get().strip()
        if not token:
            messagebox.showwarning("ناقص توكن", "الصق التوكن الأول.")
            return
        if not code:
            messagebox.showwarning("ناقص كود", "اكتب كود الموظف أو نفّذ استعلام يجيبه.")
            return
        set_busy(True)
        sheet_state.configure(text="بنجيب الصحيفة…")
        opts = current_opts()

        def work():
            events.put(("sheet_done", (code, fetch_sheet(token, code, opts))))
        threading.Thread(target=work, daemon=True).start()

    def lookup_done(out):
        set_busy(False)
        if "error" in out:
            progress.configure(text="حصل خطأ غير متوقع: " + out["error"])
            return
        if out.get("token") and out["token"] != token_var.get().strip():
            token_var.set(out["token"])
        progress.configure(text="وقفنا بعد أول رفض أو تقييد." if out.get("stopped") else "خلصنا.")
        code = out.get("emp_code") or ""
        if code:
            emp_var.set(code)
        rows = merge_rows(out.get("full"), out.get("first"))
        if rows:
            fill_fields(rows)
        if sheet_var.get() and code and not out.get("stopped"):
            start_sheet(code, token=out.get("token"))

    def sheet_done(payload):
        set_busy(False)
        code, sheet = payload
        if not sheet.get("ok"):
            sheet_state.configure(text="الصحيفة ما نزلتش: " + sheet.get("message", "سبب غير معروف"))
            return
        folder = os.path.join(os.path.expanduser("~"), "Desktop", "صحف_المعلمين")
        try:
            os.makedirs(folder, exist_ok=True)
        except Exception:
            folder = os.getcwd()
        path = os.path.join(folder, safe_filename(code, "صحيفة") + ".pdf")
        with open(path, "wb") as handle:
            handle.write(sheet["bytes"])
        ui["pdf"] = path
        print_button.configure(state="normal")
        sheet_state.configure(text="اتحفظت: " + path + " (%d كيلو)" % (len(sheet["bytes"]) // 1024))

    def poll():
        try:
            while True:
                kind, data = events.get_nowait()
                if kind == "progress":
                    progress.configure(text=data)
                elif kind == "attempt":
                    add_attempt(data)
                elif kind == "lookup_done":
                    lookup_done(data)
                elif kind == "sheet_done":
                    sheet_done(data)
        except queue.Empty:
            pass
        root.after(120, poll)

    def attempts_lines():
        lines = []
        for row in attempts.get_children():
            v = attempts.item(row, "values")
            lines.append("%s. %s | %s | %s" % (v[0], v[1], v[3], v[4]))
        return lines

    def to_clipboard(text, message):
        root.clipboard_clear()
        root.clipboard_append(text)
        progress.configure(text=message)

    def copy_result():
        lines = [APP_NAME + " — نتيجة الاستعلام"] + attempts_lines()
        if emp_var.get().strip():
            lines.append("كود الموظف: " + emp_var.get().strip())
        to_clipboard("\n".join(lines), "اتنسخت نتيجة البحث.")

    def copy_fields():
        lines = []
        for row in fields.get_children():
            v = fields.item(row, "values")
            lines.append("%s: %s" % (v[0], v[2] if v[2] else "—"))
        to_clipboard("\n".join(lines), "اتنسخ الجدول.")

    def export_csv():
        if not fields.get_children():
            messagebox.showinfo("مفيش بيانات", "نفّذ استعلام الأول.")
            return
        path = filedialog.asksaveasfilename(defaultextension=".csv", initialfile="teacher-fields.csv",
                                            filetypes=[("CSV", "*.csv")])
        if not path:
            return
        with open(path, "w", encoding="utf-8-sig", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow(["الحقل", "المفتاح", "القيمة"])
            for row in fields.get_children():
                writer.writerow(list(fields.item(row, "values")))
        progress.configure(text="اتحفظ الملف.")

    def save_diag():
        lines = [APP_NAME + " — تقرير تشخيص (بدون أي بيانات)", "الإصدار: " + APP_VERSION,
                 "الوقت: " + datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
                 "قاعدة الخدمة: " + API_BASE, ""] + attempts_lines() + \
                ["", "ملاحظة: التقرير ده مفيهوش توكن ولا أرقام ولا أسماء."]
        path = filedialog.asksaveasfilename(defaultextension=".txt", initialfile="teacher-probe-diagnostics.txt",
                                            filetypes=[("Text", "*.txt")])
        if path:
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("\n".join(lines))
            progress.configure(text="اتحفظ تقرير التشخيص.")

    def print_sheet():
        if ui["pdf"] and os.path.exists(ui["pdf"]):
            open_path(ui["pdf"])

    run_button.configure(command=start_lookup)
    sheet_button.configure(command=lambda: start_sheet())
    print_button.configure(command=print_sheet)
    ttk.Button(row3, text="نسخ نتيجة البحث", command=copy_result).pack(side="right")
    ttk.Button(row3, text="حفظ تقرير تشخيص (بدون بيانات)", command=save_diag).pack(side="right", padx=(8, 0))
    ttk.Button(row5, text="نسخ الجدول", command=copy_fields).pack(side="right")
    ttk.Button(row5, text="تصدير CSV", command=export_csv).pack(side="right", padx=(8, 0))

    if demo:
        token_var.set("aaa.bbb.ccc")
        id_var.set("29708150000000")
        add_attempt(_record("1) بحث بالرقم القومي", EXIST_URL, 200, "JSON — قايمة فيها 1 عنصر", "ok", 0.84))
        add_attempt(_record("2) البيانات الكاملة", FULL_URL, 401, "رفض صلاحية (401) — التوكن مش مقبول", "bad", 0.42))
        emp_var.set("1234")
        fill_fields([("كود الموظف", "employeeCode", "1234"), ("الاسم بالكامل", "fullName", "اسم وهمي للعرض"),
                     ("الرقم القومي", "nationalId", "297••••••••328"), ("الوظيفة الحالية", "currentJob", "وظيفة وهمية"),
                     ("المحافظة", "addressGovernorate", "محافظة وهمية"), ("البريد الإلكتروني", "email", "")])
        sheet_state.configure(text="عرض وهمي: مفيش أي نداء اتعمل")
    refresh_token()
    poll()
    if shot:
        def grab():
            root.update()
            os.system("scrot -o %s" % shot)
            root.destroy()
        root.after(1500, grab)
    root.mainloop()


def selftest():
    """اختبارات محلية بدون أي شبكة — تُشغّل بـ --selftest."""
    failures = []
    passed = 0

    def check(name, condition):
        nonlocal passed
        if condition:
            passed += 1
            print("PASS", name)
        else:
            failures.append(name)
            print("FAIL", name)

    check("mask hides middle", mask("29708012700328") == "297" + "•" * 8 + "328")
    check("jwt shape", looks_like_jwt("aaa.bbb.ccc") and not looks_like_jwt("Bearer x"))
    check("nid length", validate_national_id("2970801270032")[0] is False)
    check("nid century", validate_national_id("19708012700328")[0] is False)
    check("nid month", validate_national_id("29713012700328")[0] is False)
    check("nid ok", validate_national_id("29708012700328")[0] is True)
    payload = {"data": [{"EMP_CODE": 1234, "emp_full_name": "اسم وهمي", "NATIONAL_ID_NUM": "29708012700328",
                         "EMP_BIRTH_DATE": "1997-08-01T00:00:00", "jobDesc": "وظيفة وهمية"}]}
    rows = dict((name, value) for _label, name, value in extract_fields(payload))
    check("extract code", rows["employeeCode"] == "1234")
    check("extract name", rows["fullName"] == "اسم وهمي")
    check("extract current job", rows["currentJob"] == "وظيفة وهمية")
    check("missing stays empty", rows["mobile"] == "")
    check("emp code found", find_emp_code(payload) == "1234")
    check("401 classified", classify(401, "application/json", b"{}")[1] == "bad")
    check("429 classified", classify(429, "text/plain", b"")[1] == "bad")
    check("html login classified", classify(200, "text/html", b"<html>login microsoft</html>")[1] == "bad")
    check("json list classified", classify(200, "application/json", b"[1,2,3]")[1] == "ok")
    check("pdf classified", classify(200, "application/pdf", b"%PDF-1.4")[0].startswith("رد PDF"))
    check("clean plain", clean_token("  abc.def.ghi\n") == ("abc.def.ghi", False))
    check("clean bearer", clean_token("Bearer abc.def.ghi") == ("abc.def.ghi", True))
    check("clean quoted bearer", clean_token('"Bearer abc.def.ghi"') == ("abc.def.ghi", True))
    check("clean header line", clean_token("Authorization: Bearer abc.def.ghi\r\n") == ("abc.def.ghi", True))
    check("clean json", clean_token('{"token":"abc.def.ghi"}') == ("abc.def.ghi", False))
    check("clean wrapped", clean_token("abc.def\nghi") == ("abc.defghi", False))
    check("header form hides token", "abc" not in header_form("Bearer abc.def.ghi"))
    check("snippet redacts", "123456789" not in safe_snippet(b'{"m":"user 123456789 denied"}'))
    check("snippet hides long", "abcdefghijklmnopqrstuvwxyz0123456789" not in safe_snippet(b"tok abcdefghijklmnopqrstuvwxyz0123456789"))
    check("claim keys only", claim_info("aaa.bbb.ccc")[0] == [])
    import base64 as _b
    _pl = _b.urlsafe_b64encode(json.dumps({"aud": "api://x", "iss": "https://login.example/12345678-1234-1234-1234-123456789012/v2.0",
                                          "exp": time.time() + 3600, "name": "SECRETNAME", "oid": "OIDVAL"}).encode()).decode().rstrip("=")
    _sum = claim_summary("a." + _pl + ".c")
    check("claim summary shows aud iss exp", "aud=api://x" in _sum and "<GUID>" in _sum and "باقي" in _sum)
    check("claim summary hides personal", "SECRETNAME" not in _sum and "OIDVAL" not in _sum and "12345678-1234" not in _sum)
    _opts = {"ed": "704", "sc": "123", "md": "14", "ut": "Bearer u.t.k"}
    _body = search_body("29708012700328", _opts)
    check("search body shape", _body["userType"] == 4 and _body["EdaraCode"] == 704 and _body["schoolCode"] == 123
          and _body["searchCriteria"] == "29708012700328" and _body["search"] == {"value": "", "regex": False}
          and _body["length"] == 50 and _body["draw"] == 1)
    _extra = build_extra(_opts)
    check("headers Ed Sc Md Ty Ut", _extra == {"Ty": "4", "Ed": "704", "Sc": "123", "Md": "14", "Ut": "u.t.k"})
    _resp = {"data": [{"empCode": 77, "fullName": "اسم وهمي", "edaraName": "إدارة وهمية", "gehaName": "جهة وهمية", "jobName": "وظيفة وهمية"}]}
    _rows = dict((n, v) for _l, n, v in merge_rows(None, _resp))
    check("search response fields", _rows["employeeCode"] == "77" and _rows["edaraName"] == "إدارة وهمية"
          and _rows["currentJob"] == "وظيفة وهمية" and _rows["fullName"] == "اسم وهمي")
    check("version bumped", APP_VERSION == "0.12")
    _s1 = {"draw": 1, "recordsTotal": 0, "recordsFiltered": 0, "data": []}
    check("structure empty data", "data:قايمة(0)" in structure_summary(_s1) and "recordsTotal:رقم=0" in structure_summary(_s1))
    _s2 = {"data": [{"fullName": "SECRETNAME", "employeeNo": 1662496, "x": 1}]}
    check("tolerant emp code alt key", find_emp_code(_s2) == "1662496")
    check("structure hides values", "SECRETNAME" not in structure_summary(_s2) and "1662496" not in structure_summary(_s2))
    check("stringified json", find_emp_code({"d": '{"empCode": 55}'}) == "55")
    check("nested object", find_emp_code({"result": {"items": [{"EmpCode": 9001}]}}) == "9001")
    check("empty token status", token_summary("")[1] == "idle")
    check("bad token status", token_summary("abc")[1] == "warn")
    check("safe filename", safe_filename("297/080:12") == "297_080_12")
    print("\nTOTAL PASS=%d FAIL=%d" % (passed, len(failures)))
    return 0 if not failures else 1


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        sys.exit(selftest())
    shot = sys.argv[sys.argv.index("--shot") + 1] if "--shot" in sys.argv else None
    run_gui(demo="--demo" in sys.argv, shot=shot)
