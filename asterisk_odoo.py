#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import time
import re
import json
import logging
from datetime import datetime

import requests
import asterisk.manager

# ------------------ Logging ------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [AMI] %(levelname)s: %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger("ami_monitor")

# ------------------ تنظیمات ------------------

AMI_HOST = "127.0.0.1"
AMI_PORT = 5038
AMI_USER = "monitor"            # یوزری که در manager.conf ساختی
AMI_SECRET = "8KRS956PARry"     # پسورد AMI

ODOO_URL = "https://sabz.colonyia.com/voip/incoming"
ODOO_TOKEN = "4429d9760c38f7c2e18f442450dcd12a7db88b35"   # api_token رکورد asterisk.server

# کانتکست‌هایی که تماس ورودی محسوب می‌شن (به دلخواه خودت تنظیم کن)
INBOUND_CONTEXT_HINTS = {
    "from-trunk",
    "from-external",
    "incoming",
    "from-pstn",
    "from-did-direct",
    "macro-dial",
}

# برای جدا کردن داخلی‌ها از DialString مثل PJSIP/305&SIP/306
RE_TARGET = re.compile(r"(?:SIP|PJSIP|IAX2|Local)/([0-9A-Za-z_-]+)")


# ------------------ توابع کمکی ------------------

def now_utc_iso():
    """زمان فعلی به صورت ISO UTC برای ارسال به اودو."""
    return datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")


def ev_get(ev, name, default=""):
    """گرفتن هدر event به شکل safe."""
    try:
        return ev.get_header(name, default)
    except Exception:
        return default


def extract_caller(ev):
    """
    شماره تماس‌گیرنده را از Event استخراج می‌کند.
    سعی می‌کنیم از فیلدهای مختلف CallerIDNum / ConnectedLineNum و غیره بخوانیم.
    """
    for key in ("CallerIDNum", "CallerID", "ConnectedLineNum", "CallerIDName"):
        val = ev_get(ev, key, "")
        if val and any(ch.isdigit() for ch in val):
            m = re.search(r"(\+?\d{5,20})", str(val))
            return m.group(1) if m else str(val)

    ch = ev_get(ev, "Channel", "") or ev_get(ev, "SrcUniqueID", "")
    m = re.search(r"/(\+?\d{5,20})", str(ch))
    return m.group(1) if m else ""


def extract_targets(dialstring, destination=""):
    """
    از DialString یا Destination داخلی‌هایی که زنگ می‌خورند را پیدا می‌کند.
    مثال: 'SIP/305&PJSIP/306' -> ['305', '306']
    """
    candidates = []
    for src in filter(None, [dialstring, destination]):
        parts = src.split("&")
        for p in parts:
            m = RE_TARGET.search(p)
            if m:
                candidates.append(m.group(1))
            else:
                num = re.sub(r"[^\dA-Za-z_-]", "", p)
                if num:
                    candidates.append(num)

    result = []
    for c in candidates:
        if c not in result:
            result.append(c)
    return result


def extract_extension_from_channel_or_ext(ev):
    """
    برای Eventهایی مثل Hangup، داخلی را از Channel یا Exten در می‌آوریم.
    مثال Channel: 'SIP/311-00000012' -> ext='311'
    """
    channel = ev_get(ev, "Channel", "") or ""
    m = re.search(r"(?:SIP|PJSIP|Local)/(\d{2,6})", channel)
    if m:
        return m.group(1)

    exten = ev_get(ev, "Exten", "")
    if re.fullmatch(r"\d{2,6}", exten or ""):
        return exten

    return ""


def looks_inbound(ev):
    """
    تشخیص اینکه این تماس ورودی از بیرون است یا نه.
    """
    ctx = (ev_get(ev, "Context", "") or ev_get(ev, "DestContext", "")).lower()
    caller = extract_caller(ev) or ""

    # سعی می‌کنیم مقصد را از چند فیلد مختلف پیدا کنیم
    dest_raw = (
        ev_get(ev, "Dialstring", "")
        or ev_get(ev, "DialString", "")
        or ev_get(ev, "Destination", "")
        or ev_get(ev, "Exten", "")
        or ""
    )

    # داخلی از طریق Channel مثل SIP/311-00000 را هم در نظر می‌گیریم
    channel = ev_get(ev, "Channel", "") or ""
    chan_match = re.search(r"(?:SIP|PJSIP|Local)/(\d{2,6})", channel)

    # ۱) داخلی وقتی که عبارتی مثل SIP/311 یا PJSIP/311 باشد
    proto_match = re.search(r"(?:SIP|PJSIP|Local)/(\d{2,6})", dest_raw)

    # ۲) داخلی وقتی که فقط عدد خالص ۲ تا ۶ رقمی باشد (مثل '311')
    pure_ext_match = re.fullmatch(r"\d{2,6}", dest_raw)

    has_internal = bool(proto_match or pure_ext_match or chan_match)
    has_external_caller = bool(re.search(r"\d{6,}", caller))

    log.info(
        f"[AMI] looks_inbound? ctx='{ctx}', caller='{caller}', "
        f"dest_raw='{dest_raw}', channel='{channel}', "
        f"has_internal={has_internal}, has_external_caller={has_external_caller}"
    )

    # اگر کانتکست در لیست کانتکست‌های ورودی باشد، به احتمال زیاد تماس ورودی است
    if ctx in (c.lower() for c in INBOUND_CONTEXT_HINTS):
        return True

    # اگر شماره تماس‌گیرنده شبیه شماره بیرونی باشد و مقصد داخلی داشته باشیم
    if has_internal and has_external_caller:
        return True

    return False

def normalize_number(raw):
    """Normalize number to E.164 format: +98XXXXXXXXXX"""
    if not raw:
        return ""
    
    digits = re.sub(r"\D", "", str(raw))

    # اگر شماره با 0098 شروع شد
    if digits.startswith("0098"):
        digits = digits[4:]
    # اگر شماره با 098 شروع شد
    elif digits.startswith("098"):
        digits = digits[3:]
    # اگر شماره با 98 شروع شد
    elif digits.startswith("98"):
        digits = digits[2:]
    # اگر شماره با صفر شروع شد → صفر را حذف می‌کنیم
    elif digits.startswith("0"):
        digits = digits[1:]

    # حالا digits باید 10 رقمی باشد (موبایل یا ثابت)
    return f"+98{digits}"


def post_to_odoo(payload):
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {ODOO_TOKEN}",
    }
    log.info(f"[ODOO] POST {ODOO_URL} payload={payload}")
    try:
        r = requests.post(ODOO_URL, headers=headers, json=payload, timeout=5)
        log.info(f"[ODOO] Response {r.status_code}: {r.text}")
    except Exception as e:
        log.error(f"[ODOO] ERROR sending request: {e}")


# ------------------ هندلر رویدادهای AMI ------------------

def handle_event(ev, manager):
    """
    هندلر مخصوص رویدادهای Dial / DialBegin برای RING
    """
    log.info(f"[AMI] Handle Event starts")
    ev_name = ev.name

    if ev_name not in ("Dial", "DialBegin"):
        log.info("Event not Dial or DialBegin")
        return False

    if not looks_inbound(ev):
        log.info("looks for inbound")
        return False

    caller_raw = extract_caller(ev)
    caller = normalize_number(caller_raw)
    linkedid = ev_get(ev, "Linkedid", "")
    uniqueid = ev_get(ev, "Uniqueid", "")

    log.info(f"caller is : {caller}")
    dialstring = ev_get(ev, "Dialstring", "") or ev_get(ev, "DialString", "")
    destination = ev_get(ev, "Destination", "")
    targets = extract_targets(dialstring, destination)

    payload = {
        "event": "ring",
        "timestamp": now_utc_iso(),
        "caller": callerid,
        "targets": targets,
        "linkedid": linkedid,
        "uniqueid": uniqueid,
        "direction": "incoming",
    }

    log.info(f"[AMI] INBOUND RING: {payload}")
    post_to_odoo(payload)

    return False


def handle_any(ev, manager):
    """
    هندلر عمومی برای لاگ کردن رویدادهای مهم و
    ارسال HANGUP به اودو.
    """
    name = ev.name
    interesting = {"Newchannel", "Newstate", "Hangup"}
    if name in interesting:
        log.info(f"[AMI] EVENT {name}: {ev.headers}")

    # فقط روی Hangup، یک payload جداگانه برای اودو بفرستیم
    if name == "Hangup":
        caller_raw = extract_caller(ev)
        caller = normalize_number(caller_raw)
        ext = extract_extension_from_channel_or_ext(ev)
        linkedid = ev_get(ev, "Linkedid", "")
        uniqueid = ev_get(ev, "Uniqueid", "")
        cause = ev_get(ev, "Cause", "")
        cause_txt = ev_get(ev, "Cause-txt", "")
        ctx = ev_get(ev, "Context", "")

        targets = [ext] if ext else []

        payload = {
            "event": "hangup",
            "timestamp": now_utc_iso(),
            "caller": caller,
            "targets": targets,
            "linkedid": linkedid,
            "uniqueid": uniqueid,
            "cause": cause,
            "cause_txt": cause_txt,
            "context": ctx,
        }

        log.info(f"[AMI] HANGUP payload: {payload}")
        post_to_odoo(payload)

    return False


# ------------------ main loop ------------------

def main():
    while True:
        mgr = asterisk.manager.Manager()
        try:
            log.info(f"Connecting to AMI {AMI_HOST}:{AMI_PORT} ...")
            mgr.connect(AMI_HOST, AMI_PORT)
            mgr.login(AMI_USER, AMI_SECRET)
            log.info("[AMI] Connected and logged in.")

            # RING
            mgr.register_event("Dial", handle_event)
            mgr.register_event("DialBegin", handle_event)

            # لاگ عمومی + HANGUP
            mgr.register_event("*", handle_any)

            while True:
                time.sleep(1)

        except asterisk.manager.ManagerSocketException as e:
            log.error(f"[AMI] Socket error: {e}")
        except asterisk.manager.ManagerAuthException as e:
            log.error(f"[AMI] Auth error: {e}")
        except asterisk.manager.ManagerException as e:
            log.error(f"[AMI] Manager error: {e}")
        except KeyboardInterrupt:
            log.warning("[AMI] KeyboardInterrupt, exiting...")
            try:
                mgr.logoff()
            except Exception:
                pass
            mgr.close()
            break
        except Exception as e:
            log.error(f"[AMI] Unexpected error: {e}")
        finally:
            try:
                mgr.close()
            except Exception:
                pass
            log.warning("[AMI] Disconnected, retrying in 5 seconds...")
            time.sleep(5)


if __name__ == "__main__":
    main()
