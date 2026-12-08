"""Generate the non-technical executive summary."""

from email_audit.dns.dkim import weak_dkim_keys
from email_audit.reporting.definitions import load_definitions

TEXT = load_definitions("narratives")["executive_summary"]


def build_executive_summary(domain, results, auth_results=None, spoof_result=None):
    """Summarise the assessment evidence and its business implications."""
    spf, dkim, dmarc, mta = results[:4]
    summary = [TEXT["introduction"].format(domain=domain)]

    controls_present = (
        spf["assessment"] in {"SECURE", "ACCEPTABLE", "INSECURE"}
        and dkim["assessment"] == "PRESENT"
        and dmarc["assessment"] in {"SECURE", "ACCEPTABLE", "INSECURE"}
    )
    authentication = (
        [auth_results.get(control) for control in ("spf", "dkim", "dmarc")]
        if auth_results else []
    )
    sample_passed = authentication and all(result == "pass" for result in authentication)
    if controls_present and sample_passed:
        evidence = [TEXT["controls_present_sample_passed"]]
    else:
        evidence = [TEXT["controls_present"] if controls_present else TEXT["controls_unconfirmed"]]
    if sample_passed:
        if not controls_present:
            evidence.append(TEXT["sample_passed"])
    elif auth_results:
        if "fail" in authentication:
            evidence.append(TEXT["sample_failed"])
        incomplete = [
            TEXT[f"sample_check_{control}"]
            for control, result in zip(("spf", "dkim", "dmarc"), authentication)
            if result not in ("pass", "fail")
        ]
        if incomplete:
            checks = (incomplete[0] if len(incomplete) == 1 else
                      ", ".join(incomplete[:-1]) + " and " + incomplete[-1])
            evidence.append(TEXT["sample_incomplete"].format(checks=checks))
    else:
        evidence.append(TEXT["sample_not_supplied"])
    if dmarc.get("coverage_limited"):
        evidence.append(TEXT["sender_protection_limited"])
    elif dmarc["assessment"] == "INSECURE":
        evidence.append(TEXT["sender_protection_monitoring"])
    elif spf["assessment"] == "INSECURE":
        evidence.append(TEXT["sender_protection_weak"])
    elif any(control["assessment"] == "UNKNOWN" for control in (spf, dmarc)):
        evidence.append(TEXT["sender_protection_unconfirmed"])
    spoof_delivered = bool(spoof_result and spoof_result.get("successful"))
    if spoof_result and not spoof_delivered:
        key = ("impersonation_relay_rejected"
               if spoof_result.get("assessment") == "REJECTED BY SMTP RELAY"
               else "impersonation_not_delivered")
        evidence.append(TEXT[key].format(domain=domain))
    summary.append(" ".join(evidence))
    if spoof_delivered:
        summary.append(TEXT["impersonation_delivered"].format(domain=domain))

    issues = []
    if mta["assessment"] == "MISSING":
        issues.append(TEXT["transport_missing"])
    elif mta["assessment"] in ("INSECURE", "ACCEPTABLE"):
        issues.append(TEXT["transport_not_enforced"])
    elif mta["assessment"] == "UNKNOWN":
        issues.append(TEXT["transport_unconfirmed"])

    weak_keys = weak_dkim_keys(dkim)
    if weak_keys:
        issues.append(TEXT["weak_signing_key"])

    tls_rpt = next((result for result in results if result["control"] == "TLS-RPT"), None)
    if tls_rpt and tls_rpt["assessment"] == "MISSING":
        issues.append(TEXT["delivery_reporting_missing"])
    elif tls_rpt and tls_rpt["assessment"] == "INVALID":
        issues.append(TEXT["delivery_reporting_invalid"])
    elif tls_rpt and tls_rpt["assessment"] == "UNKNOWN":
        issues.append(TEXT["delivery_reporting_unconfirmed"])

    confirmed_weaknesses = (
        mta["assessment"] in {"MISSING", "INSECURE", "ACCEPTABLE"}
        or bool(weak_keys)
        or (tls_rpt and tls_rpt["assessment"] in {"MISSING", "INVALID"})
        or any(control["assessment"] in {"MISSING", "INSECURE"} for control in (spf, dmarc))
        or dmarc.get("coverage_limited")
    )
    if issues:
        lead = "additional_issues" if confirmed_weaknesses else "additional_issues_unconfirmed"
        summary.append(" ".join([TEXT[lead]] + issues))

    if spoof_delivered:
        summary.append(TEXT["conclusion_impersonation"])
    elif confirmed_weaknesses:
        summary.append(TEXT["conclusion_confirmed_improvements"])
    elif (
        issues or not controls_present or "fail" in authentication
        or any(control["assessment"] in {"INSECURE", "UNKNOWN"} for control in (spf, dmarc))
        or dmarc.get("coverage_limited")
    ):
        summary.append(TEXT["conclusion_improvements"])
    else:
        summary.append(TEXT["conclusion"])

    return "\n\n".join(summary)
