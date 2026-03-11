from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
import re
from urllib.parse import urlparse

URGENT_WORDS = [
    "urgent",
    "immediately",
    "action required",
    "verify",
    "locked",
]

SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "click", "country", "gq", "tk"
}

LEGIT_DOMAINS = [
    "paypal.com",
    "google.com",
    "microsoft.com",
    "apple.com",
    "amazon.com",
]

DEFAULT_HEURISTICS = {
    "SPOOFED_SENDER": 40,
    "SPOOFED_URL_DOMAIN": 35,
    "BLOCKLIST_MATCH": 45,
    "IP_IN_URL": 30,
    "SUSPICIOUS_TLD": 20,
    "MALFORMED_URL": 15,
    "URGENT_LANGUAGE_PER_HIT": 5,
    "URGENT_LANGUAGE_CAP": 20,
}


@dataclass(slots=True)
class PolicyRule:
    kind: str
    match_type: str
    value: str
    note: str = ""
    rule_id: int | None = None


@dataclass(slots=True)
class IOC:
    type: str
    value: str
    source: str
    policy_state: str = "none"
    policy_rule_id: int | None = None
    policy_rule_value: str | None = None
    policy_rule_note: str | None = None

    def to_dict(self) -> dict[str, str | int | None]:
        return asdict(self)


@dataclass(slots=True)
class Finding:
    code: str
    title: str
    weight: int
    why_it_matters: str
    evidence: str
    recommended_action: str
    suppressed: bool = False
    policy_state: str = "none"
    policy_rule_id: int | None = None
    policy_rule_value: str | None = None

    def to_dict(self) -> dict[str, str | int | bool | None]:
        return asdict(self)


@dataclass(slots=True)
class ScanResult:
    verdict: str
    score: int
    severity: str
    executive_summary: str
    findings: list[Finding] = field(default_factory=list)
    iocs: list[IOC] = field(default_factory=list)
    sender_domain: str | None = None
    filename: str | None = None
    content_sha256: str = ""
    content_preview: str = ""
    policy_matches: list[dict[str, str | int | None]] = field(default_factory=list)
    heuristic_weights: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        return {
            "verdict": self.verdict,
            "score": self.score,
            "severity": self.severity,
            "executive_summary": self.executive_summary,
            "findings": [finding.to_dict() for finding in self.findings],
            "iocs": [ioc.to_dict() for ioc in self.iocs],
            "sender_domain": self.sender_domain,
            "filename": self.filename,
            "content_sha256": self.content_sha256,
            "content_preview": self.content_preview,
            "policy_matches": list(self.policy_matches),
            "heuristic_weights": dict(self.heuristic_weights),
        }


def read_email_text(file_path: str) -> str:
    with open(file_path, "r", encoding="utf-8", errors="ignore") as file:
        return file.read()


def extract_urls(text: str) -> list[str]:
    return re.findall(r'https?://[^\s"<>]+', text, flags=re.IGNORECASE)


def is_ip_host(host: str) -> bool:
    return bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host))


def get_domain(host: str) -> str:
    return host.split(":")[0].lower()


def has_uncommon_tld(domain: str) -> bool:
    parts = domain.split(".")
    if len(parts) < 2:
        return True
    return parts[-1] in SUSPICIOUS_TLDS


def looks_like_spoof(domain: str) -> tuple[bool, str]:
    domain = domain.lower()

    def normalize(value: str) -> str:
        return (
            value.replace("I", "l")
            .replace("1", "l")
            .replace("0", "o")
            .lower()
        )

    def one_char_diff(left: str, right: str) -> bool:
        if len(left) != len(right):
            return False
        return sum(1 for x, y in zip(left, right) if x != y) == 1

    normalized_domain = normalize(domain)

    for legit in LEGIT_DOMAINS:
        normalized_legit = normalize(legit)

        if normalized_domain == normalized_legit and domain != legit:
            return True, f"Domain looks like '{legit}' (possible spoof): {domain}"

        if one_char_diff(domain, legit):
            return True, f"1-char typo of '{legit}' (possible spoof): {domain}"

    return False, ""


def find_sender_domain(text: str) -> str | None:
    match = re.search(
        r"^from:\s*.*?@([a-zA-Z0-9\.\-]+\.[a-zA-Z]{2,})",
        text,
        flags=re.IGNORECASE | re.MULTILINE,
    )
    if not match:
        return None
    return match.group(1).strip().lower()


def detect_urgent_language(text: str) -> list[str]:
    lower_text = text.lower()
    return [word for word in URGENT_WORDS if word in lower_text]


def scan_email_text(
    text: str,
    filename: str | None = None,
    policy_rules: list[PolicyRule | dict[str, str | int | None]] | None = None,
    heuristic_weights: dict[str, int] | None = None,
) -> ScanResult:
    rules = [_coerce_policy_rule(rule) for rule in (policy_rules or [])]
    weights = dict(DEFAULT_HEURISTICS)
    if heuristic_weights:
        for key, value in heuristic_weights.items():
            if key in weights:
                weights[key] = int(value)

    findings: list[Finding] = []
    iocs: list[IOC] = []
    seen_iocs: set[tuple[str, str, str]] = set()
    seen_findings: set[tuple[str, str, bool, str, str | None]] = set()

    sender_domain = find_sender_domain(text)
    urls = extract_urls(text)
    urgent_phrases = detect_urgent_language(text)

    def add_ioc(ioc_type: str, value: str, source: str, rule: PolicyRule | None = None) -> None:
        key = (ioc_type, value, source)
        if key in seen_iocs:
            return
        seen_iocs.add(key)
        policy_state = rule.kind if rule else "none"
        iocs.append(
            IOC(
                type=ioc_type,
                value=value,
                source=source,
                policy_state=policy_state,
                policy_rule_id=rule.rule_id if rule else None,
                policy_rule_value=rule.value if rule else None,
                policy_rule_note=rule.note if rule else None,
            )
        )

    def add_finding(finding: Finding) -> None:
        key = (
            finding.code,
            finding.evidence,
            finding.suppressed,
            finding.policy_state,
            finding.policy_rule_value,
        )
        if key in seen_findings:
            return
        seen_findings.add(key)
        findings.append(finding)

    def build_policy_metadata(rule: PolicyRule | None) -> tuple[str, int | None, str | None]:
        if rule is None:
            return "none", None, None
        return rule.kind, rule.rule_id, rule.value

    for url in urls:
        add_ioc("url", url, "body")
        try:
            parsed = urlparse(url)
            host = parsed.netloc.strip()
            if not host:
                raise ValueError("missing host")
            domain = get_domain(host)
        except Exception:
            add_finding(
                Finding(
                    code="MALFORMED_URL",
                    title="Malformed URL",
                    weight=weights["MALFORMED_URL"],
                    why_it_matters="Broken or intentionally malformed links often hide the true destination.",
                    evidence=url,
                    recommended_action="Do not open the link. Validate the sender and inspect the raw message.",
                )
            )
            continue

        chosen_rule = evaluate_policy(domain, rules)
        if is_ip_host(domain):
            add_ioc("ip", domain, "url_host", chosen_rule)
        else:
            add_ioc("domain", domain, "url_host", chosen_rule)

        if chosen_rule and chosen_rule.kind == "block":
            add_finding(
                Finding(
                    code="BLOCKLIST_MATCH",
                    title="Blocklisted infrastructure matched",
                    weight=weights["BLOCKLIST_MATCH"],
                    why_it_matters="The message references infrastructure already marked as unsafe by local policy.",
                    evidence=f"{domain} matched blocklist rule '{chosen_rule.value}'",
                    recommended_action="Escalate to security operations and keep the message quarantined.",
                    policy_state="block",
                    policy_rule_id=chosen_rule.rule_id,
                    policy_rule_value=chosen_rule.value,
                )
            )

        spoofed_url, spoof_message = looks_like_spoof(domain)
        if spoofed_url:
            policy_state, policy_rule_id, policy_rule_value = build_policy_metadata(chosen_rule)
            suppressed = chosen_rule is not None and chosen_rule.kind == "allow"
            add_finding(
                Finding(
                    code="SPOOFED_URL_DOMAIN",
                    title="URL domain resembles a trusted brand",
                    weight=weights["SPOOFED_URL_DOMAIN"],
                    why_it_matters="Typosquatting and visual spoofing are common techniques for credential harvesting.",
                    evidence=spoof_message,
                    recommended_action="Inspect the destination independently before any user interaction.",
                    suppressed=suppressed,
                    policy_state=policy_state if suppressed else "none",
                    policy_rule_id=policy_rule_id if suppressed else None,
                    policy_rule_value=policy_rule_value if suppressed else None,
                )
            )

        if is_ip_host(domain):
            add_finding(
                Finding(
                    code="IP_IN_URL",
                    title="URL uses a direct IP address",
                    weight=weights["IP_IN_URL"],
                    why_it_matters="Phishing campaigns often avoid domain registration by linking directly to infrastructure.",
                    evidence=url,
                    recommended_action="Treat direct-IP links as high risk and validate with network telemetry.",
                )
            )

        if has_uncommon_tld(domain):
            policy_state, policy_rule_id, policy_rule_value = build_policy_metadata(chosen_rule)
            suppressed = chosen_rule is not None and chosen_rule.kind == "allow"
            add_finding(
                Finding(
                    code="SUSPICIOUS_TLD",
                    title="Suspicious top-level domain",
                    weight=weights["SUSPICIOUS_TLD"],
                    why_it_matters="Rare or low-cost TLDs appear disproportionately in phishing and scam infrastructure.",
                    evidence=domain,
                    recommended_action="Verify ownership of the domain through trusted channels before proceeding.",
                    suppressed=suppressed,
                    policy_state=policy_state if suppressed else "none",
                    policy_rule_id=policy_rule_id if suppressed else None,
                    policy_rule_value=policy_rule_value if suppressed else None,
                )
            )

    if sender_domain:
        sender_rule = evaluate_policy(sender_domain, rules)
        add_ioc("sender_domain", sender_domain, "from_header", sender_rule)
        if sender_rule and sender_rule.kind == "block":
            add_finding(
                Finding(
                    code="BLOCKLIST_MATCH",
                    title="Blocklisted infrastructure matched",
                    weight=weights["BLOCKLIST_MATCH"],
                    why_it_matters="The sender domain is explicitly denied by local policy.",
                    evidence=f"{sender_domain} matched blocklist rule '{sender_rule.value}'",
                    recommended_action="Treat the sender as compromised or malicious until independently verified.",
                    policy_state="block",
                    policy_rule_id=sender_rule.rule_id,
                    policy_rule_value=sender_rule.value,
                )
            )

        spoofed_sender, spoof_message = looks_like_spoof(sender_domain)
        if spoofed_sender:
            policy_state, policy_rule_id, policy_rule_value = build_policy_metadata(sender_rule)
            suppressed = sender_rule is not None and sender_rule.kind == "allow"
            add_finding(
                Finding(
                    code="SPOOFED_SENDER",
                    title="Sender domain resembles a trusted brand",
                    weight=weights["SPOOFED_SENDER"],
                    why_it_matters="A spoofed sender domain is a strong phishing indicator and frequently precedes credential theft.",
                    evidence=spoof_message,
                    recommended_action="Verify the sender through a separate trusted channel before engaging.",
                    suppressed=suppressed,
                    policy_state=policy_state if suppressed else "none",
                    policy_rule_id=policy_rule_id if suppressed else None,
                    policy_rule_value=policy_rule_value if suppressed else None,
                )
            )

    if urgent_phrases:
        for phrase in urgent_phrases:
            add_ioc("urgent_phrase", phrase, "body")
        urgent_weight = min(
            len(urgent_phrases) * weights["URGENT_LANGUAGE_PER_HIT"],
            weights["URGENT_LANGUAGE_CAP"],
        )
        add_finding(
            Finding(
                code="URGENT_LANGUAGE",
                title="Urgent language detected",
                weight=urgent_weight,
                why_it_matters="Social-engineering emails often use pressure to shortcut normal verification behavior.",
                evidence=", ".join(urgent_phrases),
                recommended_action="Pause the workflow and validate the request with the supposed sender.",
            )
        )

    score = min(sum(finding.weight for finding in findings if not finding.suppressed), 100)
    severity = severity_from_score(score)
    verdict = "YES" if score >= 45 else "NO"
    policy_matches = [
        {
            "type": ioc.type,
            "value": ioc.value,
            "source": ioc.source,
            "policy_state": ioc.policy_state,
            "policy_rule_id": ioc.policy_rule_id,
            "policy_rule_value": ioc.policy_rule_value,
            "policy_rule_note": ioc.policy_rule_note,
        }
        for ioc in iocs
        if ioc.policy_state != "none"
    ]

    return ScanResult(
        verdict=verdict,
        score=score,
        severity=severity,
        executive_summary=build_executive_summary(score, severity, findings),
        findings=findings,
        iocs=iocs,
        sender_domain=sender_domain,
        filename=filename,
        content_sha256=hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest(),
        content_preview=build_preview(text),
        policy_matches=policy_matches,
        heuristic_weights=weights,
    )


def build_preview(text: str) -> str:
    collapsed = re.sub(r"\s+", " ", text).strip()
    return collapsed[:500]


def severity_from_score(score: int) -> str:
    if score <= 19:
        return "Low"
    if score <= 44:
        return "Medium"
    if score <= 69:
        return "High"
    return "Critical"


def build_executive_summary(score: int, severity: str, findings: list[Finding]) -> str:
    active_findings = [finding for finding in findings if not finding.suppressed]
    if not active_findings:
        return (
            "No phishing indicators were retained after policy evaluation. "
            "The message currently appears low risk based on the configured heuristics."
        )

    titles = {finding.code for finding in active_findings}
    phrases = []
    if "SPOOFED_SENDER" in titles:
        phrases.append("a spoofed sender domain")
    if "SPOOFED_URL_DOMAIN" in titles:
        phrases.append("a spoof-like destination")
    if "BLOCKLIST_MATCH" in titles:
        phrases.append("blocklisted infrastructure")
    if "IP_IN_URL" in titles:
        phrases.append("a direct-IP link")
    if "URGENT_LANGUAGE" in titles:
        phrases.append("pressure-oriented language")

    summary = ", ".join(phrases[:3]) if phrases else "multiple phishing indicators"
    return (
        f"{severity} risk email with a score of {score}/100. "
        f"Active findings include {summary}. "
        "Review before any user interaction or delivery decision."
    )


def evaluate_policy(domain_or_ip: str, rules: list[PolicyRule]) -> PolicyRule | None:
    value = domain_or_ip.lower()
    matches = [rule for rule in rules if rule_matches(value, rule)]
    if not matches:
        return None
    matches.sort(
        key=lambda rule: (
            0 if rule.kind == "block" else 1,
            0 if rule.match_type == "exact" else 1,
            -len(rule.value),
        )
    )
    return matches[0]


def rule_matches(value: str, rule: PolicyRule) -> bool:
    candidate = rule.value.lower()
    if rule.match_type == "exact":
        return value == candidate
    return value == candidate or value.endswith(f".{candidate}")


def _coerce_policy_rule(rule: PolicyRule | dict[str, str | int | None]) -> PolicyRule:
    if isinstance(rule, PolicyRule):
        return rule
    return PolicyRule(
        kind=str(rule["kind"]).lower(),
        match_type=str(rule["match_type"]).lower(),
        value=str(rule["value"]).lower(),
        note=str(rule.get("note") or ""),
        rule_id=int(rule["rule_id"]) if rule.get("rule_id") is not None else None,
    )
