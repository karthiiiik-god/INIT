"""Static, explainable rules for phishing and sender impersonation review."""
import ipaddress
import json
import os
import re
from difflib import SequenceMatcher
from email.utils import getaddresses
from urllib.parse import urlsplit

from app.services.email_parser import _addresses


DEFAULT_WEIGHTS = {
    "MISSING_SENDER_IDENTITY": 20,
    "UNKNOWN_SENDER_DOMAIN": 8,
    "URGENT_LANGUAGE": 10,
    "CREDENTIAL_REQUEST": 25,
    "SUSPICIOUS_URL": 25,
    "DANGEROUS_ATTACHMENT": 20,
    "REPLY_TO_MISMATCH": 20,
    "LOOKALIKE_DOMAIN": 30,
    "EXECUTIVE_IMPERSONATION": 30,
    "SENDER_DOMAIN_MISMATCH": 30,
    "DISPLAY_NAME_MISMATCH": 20,
    "CONFIDENTIAL_INFORMATION_REQUEST": 20,
    "EMAIL_AUTHENTICATION_FAILURE": 10,
}
EXECUTIVE_TERMS = ("ceo", "chief executive", "cfo", "chief financial", "cto", "chief technology", "hr manager", "finance manager", "it administrator", "it admin", "chief executive officer")
URGENT_PHRASES = (
    "immediate action required", "account will be suspended", "verify your account now",
    "urgent payment required", "password expires today", "account has been compromised",
    "act now", "within 24 hours", "final warning", "payment overdue",
)
CREDENTIAL_PHRASES = (
    "password", "login credentials", "log-in credentials", "otp", "one-time password",
    "authentication code", "banking information", "bank details", "sign in to verify",
    "enter your credentials", "confirm your password", "verify your login",
)
CONFIDENTIAL_PHRASES = (
    "salary records", "payroll file", "customer database", "customer records",
    "financial statements", "bank account details", "company credentials",
    "confidential report", "employee records", "tax records", "wire transfer",
)
DANGEROUS_EXTENSIONS = {".exe", ".scr", ".bat", ".cmd", ".js", ".vbs", ".ps1", ".jse", ".wsf", ".hta", ".lnk", ".iso"}
MACRO_EXTENSIONS = {".docm", ".xlsm", ".pptm", ".xlam", ".dotm"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "ow.ly", "cutt.ly", "rebrand.ly", "tiny.cc", "lnkd.in"}
SUSPICIOUS_TLDS = {"zip", "mov", "top", "click", "work", "gq", "country", "kim", "support"}
LOGIN_TERMS = ("login", "log-in", "signin", "sign-in", "verify", "password", "authenticate", "account/update")
PHISHING_CODES = {
    "URGENT_LANGUAGE", "CREDENTIAL_REQUEST", "SUSPICIOUS_URL", "DANGEROUS_ATTACHMENT",
    "CONFIDENTIAL_INFORMATION_REQUEST", "EMAIL_AUTHENTICATION_FAILURE",
}
IMPERSONATION_CODES = {
    "REPLY_TO_MISMATCH", "LOOKALIKE_DOMAIN", "EXECUTIVE_IMPERSONATION",
    "SENDER_DOMAIN_MISMATCH", "DISPLAY_NAME_MISMATCH",
}


def _weights() -> dict[str, int]:
    weights = dict(DEFAULT_WEIGHTS)
    raw = os.getenv("SHIELD_EMAIL_RISK_WEIGHTS", "")
    if raw:
        try:
            parsed = json.loads(raw)
            for key, value in parsed.items():
                if key in weights:
                    weights[key] = min(100, max(0, int(value)))
        except (ValueError, TypeError, json.JSONDecodeError):
            pass
    return weights


def _domain(email_address: str) -> str:
    _, addresses = _addresses(email_address)
    address = addresses.split(",", 1)[0].strip().casefold()
    if "@" not in address:
        return ""
    domain = address.rsplit("@", 1)[1].strip().rstrip(".")
    try:
        return domain.encode("idna").decode("ascii")
    except UnicodeError:
        return domain


MULTI_LABEL_PUBLIC_SUFFIXES = {"co.uk", "org.uk", "ac.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp", "com.br", "com.cn", "com.sg", "co.in"}


def _base_domain(domain: str) -> str:
    labels = [label for label in domain.casefold().split(".") if label]
    suffix = ".".join(labels[-2:])
    count = 3 if suffix in MULTI_LABEL_PUBLIC_SUFFIXES else 2
    return ".".join(labels[-count:]) if len(labels) >= count else domain.casefold()


def _lookalike(domain: str, trusted_domains: list[str]) -> tuple[str | None, float]:
    base = _base_domain(domain)
    for trusted in trusted_domains:
        trusted_base = _base_domain(trusted)
        ratio = SequenceMatcher(None, base, trusted_base).ratio()
        if base != trusted_base and ratio >= 0.78:
            return trusted, ratio
    return None, 0.0


def analyze_email(email_data: dict, trusted_domains: list[str]) -> dict:
    weights = _weights()
    trusted = sorted({domain.casefold().strip().rstrip(".") for domain in trusted_domains if domain.strip()})
    indicators: list[dict] = []
    codes = set()

    def add(code: str, title: str, explanation: str, evidence: str = ""):
        if code in codes:
            return
        codes.add(code)
        indicators.append({
            "code": code,
            "title": title,
            "points": weights.get(code, 0),
            "explanation": explanation,
            "evidence": evidence[:4000],
        })

    sender_domain = _domain(email_data.get("sender_email", ""))
    display_name = (email_data.get("sender_name") or "").casefold()
    body = (email_data.get("body") or "").casefold()
    subject = (email_data.get("subject") or "").casefold()
    combined = f"{subject}\n{body}"
    claimed_executive = next((term for term in EXECUTIVE_TERMS if term in display_name), None)
    claimed_internal_role = any(term in display_name for term in ("hr", "human resources", "finance", "it administrator", "security team", "help desk", "helpdesk", "shield"))

    if not (email_data.get("sender_email") or "").strip():
        add("MISSING_SENDER_IDENTITY", "Sender address is missing", "No sender email address could be extracted from the supplied message. Verify the original headers before relying on the claimed identity.")

    sender_lookalike, sender_similarity = _lookalike(sender_domain, trusted) if sender_domain else (None, 0.0)
    if sender_domain and sender_domain not in trusted and not sender_lookalike and not claimed_internal_role:
        add("UNKNOWN_SENDER_DOMAIN", "Sender domain is not in the trusted-domain list", "This message came from a domain that has not been configured as trusted. Unknown domains are context only and do not establish phishing.", sender_domain)

    if sender_lookalike:
        add("LOOKALIKE_DOMAIN", "Sender domain resembles a trusted domain", f"The sender domain is similar to the configured trusted domain {sender_lookalike}; visual similarity can indicate impersonation.", f"{sender_domain} → {sender_lookalike} ({sender_similarity:.0%} similarity)")

    if claimed_executive and sender_domain and sender_domain not in trusted:
        add("EXECUTIVE_IMPERSONATION", "Executive identity uses an untrusted sender domain", f"The display name claims a {claimed_executive.upper()} identity, but the sender address is outside the configured trusted domains.", f"{email_data.get('sender_name', '')} <{email_data.get('sender_email', '')}>")
    elif claimed_internal_role and sender_domain and sender_domain not in trusted and not _lookalike(sender_domain, trusted)[0]:
        add("SENDER_DOMAIN_MISMATCH", "Internal-role display name uses an untrusted domain", "The sender display name claims an internal company role, but the address does not use a configured trusted domain.", f"{email_data.get('sender_name', '')} <{email_data.get('sender_email', '')}>")

    if claimed_executive:
        sender_local = (email_data.get("sender_email", "").split("@", 1)[0]).casefold()
        role_alias = any(term.replace(" ", "") in sender_local.replace(".", "").replace("_", "").replace("-", "") for term in ("ceo", "cfo", "cto", "hrmanager", "financemanager", "itadmin"))
        name_tokens = [token for token in re.findall(r"[a-z0-9]+", display_name) if len(token) > 2 and token not in {"ceo", "cfo", "cto", "chief", "executive", "officer", "finance", "technology", "hr", "manager"}]
        name_match = bool(name_tokens) and any(token in sender_local for token in name_tokens)
        if sender_domain in trusted and not (role_alias or name_match):
            add("DISPLAY_NAME_MISMATCH", "Executive display name does not match the sender address", "The display name claims an executive identity, but the local part of the trusted-domain sender address does not resemble that identity.", f"Name: {email_data.get('sender_name', '')}; address: {email_data.get('sender_email', '')}")

    sender_addresses = {address.casefold() for _, address in getaddresses([email_data.get("sender_email", "")]) if address}
    reply_addresses = {address.casefold() for _, address in getaddresses([email_data.get("reply_to", "")]) if address}
    if sender_addresses and reply_addresses and sender_addresses.isdisjoint(reply_addresses):
        add("REPLY_TO_MISMATCH", "Reply-To differs from the sender address", "Replies would go to a different address than the visible sender. Review this routing mismatch before responding.", f"From: {email_data.get('sender_email', '')}; Reply-To: {email_data.get('reply_to', '')}")

    urgent = [phrase for phrase in URGENT_PHRASES if phrase in combined]
    if urgent:
        add("URGENT_LANGUAGE", "Urgent or threatening language", "The message uses urgency or account-threat wording that can pressure a recipient into acting without verification.", "; ".join(urgent))

    credentials = [phrase for phrase in CREDENTIAL_PHRASES if phrase in combined]
    if credentials:
        add("CREDENTIAL_REQUEST", "Possible credential or authentication-data request", "The subject or body asks for passwords, one-time codes, sign-in details, or other authentication information.", "; ".join(credentials))

    confidential = [phrase for phrase in CONFIDENTIAL_PHRASES if phrase in combined]
    if confidential:
        add("CONFIDENTIAL_INFORMATION_REQUEST", "Request for confidential company information", "The message asks for sensitive employee, customer, financial, or company records.", "; ".join(confidential))

    suspicious_links = []
    lookalike_link_matches = []
    reasons_by_url = {}
    for url in email_data.get("urls", []):
        try:
            parsed = urlsplit(url)
            host = (parsed.hostname or "").casefold().rstrip(".")
        except ValueError:
            host = ""
            parsed = None
        reasons = []
        if not parsed or parsed.scheme not in {"http", "https"} or not host:
            reasons.append("malformed web link")
        else:
            try:
                ipaddress.ip_address(host)
                reasons.append("uses an IP address instead of a domain name")
            except ValueError:
                pass
            if host in SHORTENERS:
                reasons.append("uses a URL-shortening service")
            suffix = host.rsplit(".", 1)[-1] if "." in host else ""
            if suffix in SUSPICIOUS_TLDS:
                reasons.append(f"uses the unusual .{suffix} extension")
            path = (parsed.path or "").casefold()
            if any(term in path for term in LOGIN_TERMS):
                reasons.append("URL path suggests sign-in or account verification")
            if parsed.username or parsed.password:
                reasons.append("contains embedded user information")
            lookalike, ratio = _lookalike(host, trusted)
            if lookalike:
                lookalike_link_matches.append(f"{host} resembles {lookalike} ({ratio:.0%}); {url}")
                reasons = [reason for reason in reasons if reason != "URL path suggests sign-in or account verification"]
        if reasons:
            suspicious_links.append(url)
            reasons_by_url[url] = reasons

    visible_mismatches = []
    for link in email_data.get("links", []):
        shown = (link.get("text") or "").strip()
        actual = link.get("url") or ""
        shown_domain = _domain(shown) if "@" in shown else ""
        try:
            actual_domain = (urlsplit(actual).hostname or "").casefold()
        except ValueError:
            actual_domain = ""
        if shown_domain and actual_domain and shown_domain != actual_domain:
            visible_mismatches.append(f"Displayed {shown_domain}; actual {actual_domain}")
        elif re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z]{2,}", shown.casefold()) and actual_domain and shown.casefold() != actual_domain:
            visible_mismatches.append(f"Displayed {shown}; actual {actual_domain}")

    if lookalike_link_matches and not any(item["code"] == "LOOKALIKE_DOMAIN" for item in indicators):
        add("LOOKALIKE_DOMAIN", "Link domain resembles a trusted domain", "A URL in the message uses a domain that is visually similar to a configured trusted company domain.", "\n".join(lookalike_link_matches))
    elif lookalike_link_matches:
        for item in indicators:
            if item["code"] == "LOOKALIKE_DOMAIN":
                item["evidence"] = (item["evidence"] + "\n" + "\n".join(lookalike_link_matches)).strip()
    if suspicious_links or visible_mismatches:
        evidence = []
        for url in suspicious_links:
            evidence.append(f"{url}: {', '.join(reasons_by_url.get(url, []))}")
        evidence.extend(visible_mismatches)
        add("SUSPICIOUS_URL", "Suspicious link characteristics", "One or more links use risky URL patterns or the displayed domain differs from the actual destination. Links were inspected as text only and were not opened.", "\n".join(evidence))

    dangerous = []
    macros = []
    for attachment in email_data.get("attachments", []):
        name = (attachment.get("filename") or "").casefold()
        extension = "." + name.rsplit(".", 1)[-1] if "." in name else ""
        if extension in DANGEROUS_EXTENSIONS:
            dangerous.append(name)
        elif extension in MACRO_EXTENSIONS:
            macros.append(name)
    if dangerous or macros:
        add("DANGEROUS_ATTACHMENT", "Potentially dangerous attachment metadata", "The message lists an executable/script attachment or a macro-enabled Office document. Attachment contents were not executed or opened.", ", ".join(dangerous + macros))

    auth = email_data.get("authentication", {})
    auth_failures = [f"{name.upper()}={value}" for name, value in auth.items() if name in {"spf", "dkim", "dmarc"} and str(value).upper() in {"FAIL", "SOFTFAIL", "PERMERROR"}]
    if auth_failures:
        add("EMAIL_AUTHENTICATION_FAILURE", "Provided email-authentication header reports failure", "Authentication-Results reports a failure. Missing SPF/DKIM/DMARC values remain NOT PROVIDED and are not treated as failures.", ", ".join(auth_failures))

    score = min(100, sum(item["points"] for item in indicators))
    severity = "CRITICAL" if score >= 75 else "HIGH" if score >= 50 else "MEDIUM" if score >= 25 else "LOW"
    is_impersonation = any(item["code"] in IMPERSONATION_CODES for item in indicators)
    is_phishing = score >= 25 and any(item["code"] in PHISHING_CODES for item in indicators)
    is_suspicious = score >= 25
    if is_impersonation:
        classification = "Suspected Impersonation"
    elif is_phishing:
        classification = "Potential Phishing"
    elif score >= 25:
        classification = "Suspicious Email"
    elif score:
        classification = "Low-Risk Review"
    else:
        classification = "No significant indicators"
    return {
        "risk_score": score,
        "severity": severity,
        "threat_classification": classification,
        "is_suspicious": is_suspicious,
        "is_phishing": is_phishing,
        "is_impersonation": is_impersonation,
        "indicators": indicators,
        "sender_domain": sender_domain,
        "trusted_domains": trusted,
        "authentication": auth,
    }

