import json
import base64
import re
import unittest
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from email_audit.dns.dkim import assess_dkim, assess_dkim_records
from email_audit.dns.dmarc import assess_dmarc
from email_audit.dns.mta_sts import assess_mta_sts, parse_mta_sts_policy
from email_audit.dns.spf import assess_spf
from email_audit.dns.tls_rpt import assess_tls_rpt
from email_audit.reporting.definitions import load_definitions
from email_audit.reporting.commentary import build_commentary
from email_audit.reporting.executive_summary import build_executive_summary
from email_audit.reporting.findings import build_findings
from email_audit.reporting.html import render_html
from email_audit.reporting.remediation import build_recommendations


class ReportingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
        der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        cls.dkim_record = "v=DKIM1; p=" + base64.b64encode(der).decode("ascii")

    def setUp(self):
        self.results = [
            assess_spf("v=spf1 -all"),
            assess_dkim("selector1", self.dkim_record, True),
            assess_dmarc("v=DMARC1; p=reject"),
            assess_mta_sts("v=STSv1; id=1", parse_mta_sts_policy(
                "version: STSv1\nmode: enforce\nmx: mail.example.test\nmax_age: 86400")),
        ]

    def test_findings_use_yaml_description(self):
        definitions = {"email-audit": {"description": "Review for {domain}"}}
        with patch("email_audit.reporting.findings.load_definitions", return_value=definitions):
            findings = build_findings("example.test", self.results)
        self.assertEqual(findings, [{"id": "email-audit", "description": "Review for example.test"}])

    def test_invalid_yaml_is_reported(self):
        load_definitions.cache_clear()
        resource = Mock()
        resource.joinpath.return_value.joinpath.return_value.read_text.return_value = "[invalid"
        with patch("email_audit.reporting.definitions.files", return_value=resource):
            with self.assertRaisesRegex(RuntimeError, "Unable to load reporting definitions"):
                load_definitions("broken")
        load_definitions.cache_clear()

    def test_html_escapes_external_content_and_blocks_active_markup(self):
        report = render_html(
            "<example>",
            "## Section\n\n<script>alert(1)</script>\n\n"
            "[unsafe](javascript:alert(1)) ![image](https://example.test/x)\n\n"
            "[reference](https://example.test/)",
            "Recommendation",
            self.results,
            [{"id": "<id>", "description": "<img src=x onerror=alert(1)>"}],
        )
        self.assertIn("&lt;example&gt;", report)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", report)
        self.assertIn('href="https://example.test/"', report)
        self.assertNotIn("&lt;img src=x onerror=alert(1)&gt;", report)
        self.assertNotIn("<script>alert(1)</script>", report)
        self.assertNotIn("<img", report)
        self.assertNotIn('href="javascript:', report)

    def test_html_summary_table_includes_email_sample_results_when_supplied(self):
        results = self.results + [assess_tls_rpt([])]
        sample = {"spf": "pass", "dkim": "pass", "dmarc": "pass"}
        commentary = build_commentary("example.test", results, sample)
        report = render_html("example.test", commentary, "", results, [], sample)

        self.assertIn("<th>Email Sample Result</th>", report)
        self.assertEqual(report.count("<td>PASS</td>"), 3)
        self.assertEqual(report.count("<td>N/A</td>"), 2)
        self.assertIn("Authentication-Results", report)
        self.assertIn("reflect the receiving mail system's reported evaluation", report)

    def test_html_summary_table_omits_email_sample_results_without_sample(self):
        commentary = build_commentary("example.test", self.results)
        report = render_html("example.test", commentary, "", self.results, [])

        self.assertNotIn("Email Sample Result", report)
        self.assertNotIn("Authentication-Results", report)

    def test_copy_controls_preserve_markdown_and_escape_script_data(self):
        commentary = "### Control\n\n- Item </script><script>alert(1)</script>"
        recommendations = "Recommendation\n\n### References\n\n- [ref](https://example.test)"
        report = render_html("example.test", commentary, recommendations, self.results, [])
        match = re.search(
            r'<script id="markdown-data" type="application/json">(.*?)</script>',
            report,
            re.DOTALL,
        )
        self.assertIsNotNone(match)
        data = json.loads(match.group(1))
        self.assertEqual(data["technical"], commentary)
        self.assertEqual(data["recommendations"], recommendations)
        self.assertIn(f"## Technical Commentary\n\n{commentary}", data["all"])
        self.assertIn(f"## Recommendations\n\n{recommendations}", data["all"])
        self.assertNotIn("</script><script>alert(1)</script>", report)
        for key in ("all", "executive", "technical", "recommendations"):
            self.assertIn(f'data-copy="{key}"', report)

    def test_raw_control_evidence_is_in_its_section_and_preserved_in_html(self):
        self.results[1] = assess_dkim_records([
            ("selector1", self.dkim_record, True),
            ("selector2", "unrecognised DKIM response", False),
        ])
        policy = "version: STSv1\nmode: enforce\nmx: mail.example.test\nmax_age: 86400"
        self.results[3] = assess_mta_sts(
            "v=STSv1; id=1", parse_mta_sts_policy(policy), policy_raw=policy
        )
        self.results.append(assess_tls_rpt(["v=TLSRPTv1; rua=mailto:a@example.test"]))
        commentary = build_commentary("example.test", self.results)
        for heading, evidence in (
            ("### Sender Policy Framework (SPF)", self.results[0]["raw"]),
            ("### DomainKeys Identified Mail (DKIM)", self.dkim_record),
            ("### DomainKeys Identified Mail (DKIM)", "unrecognised DKIM response"),
            ("### Domain-based Message Authentication, Reporting and Conformance (DMARC)", self.results[2]["raw"]),
            ("### Mail Transfer Agent Strict Transport Security (MTA-STS)", self.results[3]["raw"]),
            ("### Mail Transfer Agent Strict Transport Security (MTA-STS)", policy),
            ("### SMTP TLS Reporting (TLS-RPT)", self.results[4]["raw"]),
        ):
            section = commentary.split(heading, 1)[1].split("\n### ", 1)[0]
            self.assertIn(f"```text\n{evidence}\n```", section)
        report = render_html("example.test", commentary, "", self.results, [])
        self.assertIn('<pre><code class="language-text">v=spf1 -all\n</code></pre>', report)

    def test_external_email_sample_dkim_record_is_labelled_with_its_signing_domain(self):
        sample = {
            "dkim_selector": "external",
            "dkim_domain": "sender.example.test",
            "dkim_sample_key": assess_dkim("external", self.dkim_record, True),
        }
        commentary = build_commentary("example.test", self.results, sample)
        self.assertIn(
            "selector `external` on the supplied email's signing domain `sender.example.test`:\n\n"
            f"```text\n{self.dkim_record}\n```", commentary
        )

    def test_dkim_records_share_a_heading_in_selector_order(self):
        for count, heading in (
            (1, "selector `selector1`:"),
            (2, "selectors `selector1` and `selector2`, respectively:"),
            (3, "selectors `selector1`, `selector2` and `selector3`, respectively:"),
        ):
            with self.subTest(count=count):
                records = [
                    (f"selector{index}", f"record {index}", False)
                    for index in range(1, count + 1)
                ]
                self.results[1] = assess_dkim_records(records)
                commentary = build_commentary("example.test", self.results)
                section = commentary.split("### DomainKeys Identified Mail (DKIM)", 1)[1]
                section = section.split("\n### ", 1)[0]
                self.assertIn(f"DKIM DNS evidence was retrieved for {heading}", section)
                blocks = "\n\n".join(f"```text\nrecord {index}\n```"
                                     for index in range(1, count + 1))
                self.assertIn(blocks, section)
                self.assertEqual(section.count("DKIM DNS evidence was retrieved"), 1)

    def test_raw_evidence_escapes_markup_and_cannot_close_its_code_block(self):
        raw = "v=spf1 <script>alert(1)</script> &amp; ``` -all"
        self.results[0] = assess_spf(raw)
        commentary = build_commentary("example.test", self.results)
        self.assertIn(f"````text\n{raw}\n````", commentary)
        report = render_html("example.test", commentary, "", self.results, [])
        self.assertIn("v=spf1 &lt;script&gt;alert(1)&lt;/script&gt; &amp;amp; ``` -all", report)
        self.assertNotIn("<script>alert(1)</script>", report)
        self.assertIn(f"````text\\n{raw}", json.dumps(json.loads(
            re.search(r'<script id="markdown-data" type="application/json">(.*?)</script>',
                      report, re.DOTALL).group(1))["technical"]))

    def test_missing_records_do_not_produce_evidence_blocks(self):
        self.results = [
            assess_spf(""), assess_dkim("", "", False),
            assess_dmarc(""), assess_mta_sts("", parse_mta_sts_policy("")),
            assess_tls_rpt([]),
        ]
        commentary = build_commentary("example.test", self.results)
        self.assertNotIn("DNS evidence was retrieved", commentary)
        self.assertNotIn("```text", commentary)

    def test_spoof_result_is_reflected_in_html_summary(self):
        report = render_html(
            "example.test", "", "", self.results, [],
            spoof_result={"successful": True},
        )
        self.assertIn("successfully delivered a message impersonating example.test", report)

    def test_summary_separates_sample_results_from_impersonation_and_combines_issues(self):
        self.results[1].update(key_assessment="WEAK", key_bits=1024, selector="selector1")
        self.results[3] = assess_mta_sts("", parse_mta_sts_policy(""))
        self.results.append(assess_tls_rpt([]))
        summary = build_executive_summary(
            "example.test", self.results,
            {"spf": "pass", "dkim": "pass", "dmarc": "pass"},
            {"successful": True},
        )
        paragraphs = summary.split("\n\n")
        self.assertIn("supplied email passed the verification checks recorded by the receiving email system", paragraphs[1])
        self.assertIn("successfully delivered a message impersonating example.test", paragraphs[2])
        self.assertIn("interception or unauthorised modification", paragraphs[3])
        self.assertIn("weak verification safeguard was identified", paragraphs[3])
        self.assertIn("Reporting of email delivery security issues was not identified", paragraphs[3])
        self.assertIn("reduce exposure to impersonation", paragraphs[4])
        for technical_term in ("SPF", "DKIM", "DMARC", "MTA-STS", "TLS-RPT", "1024", "selector1"):
            self.assertNotIn(technical_term, summary)

    def test_summary_combines_sample_and_unconfirmed_spoof_without_overstating_results(self):
        self.results[2] = assess_dmarc(
            "v=DMARC1; p=quarantine; rua=mailto:reports@example.test"
        )
        self.results[3] = assess_mta_sts("", parse_mta_sts_policy(""))
        self.results.append(assess_tls_rpt([]))
        summary = build_executive_summary(
            "example.test", self.results,
            {"spf": "pass", "dkim": "pass", "dmarc": "pass"},
            {"successful": False, "assessment": "MESSAGE SUBMITTED"},
        )
        paragraphs = summary.split("\n\n")
        self.assertEqual(len(paragraphs), 4)
        self.assertIn("assessment was conducted against the example.test domain", paragraphs[0])
        self.assertIn("supplied email passed the verification checks", paragraphs[1])
        self.assertIn("attempt to impersonate example.test did not result in confirmed email delivery", paragraphs[1])
        self.assertIn("does not establish whether the recipient's security controls blocked", paragraphs[1])
        self.assertIn("Opportunities for improvement were, however, identified", paragraphs[2])
        self.assertIn("safeguard for encrypted email delivery to the domain was not identified", paragraphs[2])
        self.assertIn("Reporting of email delivery security issues was not identified", paragraphs[2])
        self.assertNotIn("authentication and delivery issues were not identified", summary)
        self.assertIn("confirmed weaknesses", paragraphs[3])

    def test_invalid_records_are_not_described_as_confirmed_authentication_controls(self):
        for index, result in (
            (0, assess_spf("v=spf1 -all\nv=spf1 ~all")),
            (2, assess_dmarc("v=DMARC1; p=none; p=reject")),
        ):
            with self.subTest(control=result["control"]):
                results = list(self.results)
                results[index] = result
                summary = build_executive_summary(
                    "example.test", results, {"spf": "pass", "dkim": "pass", "dmarc": "pass"}
                )
                self.assertNotIn("confirmed that email authentication controls are in place", summary)
                self.assertIn("Not all controls intended to verify the origin of email could be confirmed", summary)

    def test_summary_does_not_treat_inconclusive_results_as_missing_or_passed(self):
        self.results[3] = assess_mta_sts("v=STSv1; id=1", parse_mta_sts_policy(""))
        self.results.append(assess_tls_rpt([], error="timeout"))
        summary = build_executive_summary(
            "example.test", self.results, {"spf": "pass", "dkim": "temperror"}
        )
        self.assertIn("incomplete or inconclusive for the check used to verify the message's digital signature", summary)
        self.assertIn("the check used to apply the domain's email authentication policy", summary)
        self.assertIn("protection for messages in transit could not be confirmed", summary)
        self.assertIn("Reporting of delivery security issues could not be confirmed", summary)
        self.assertNotIn("supplied email passed", summary)
        self.assertIn("areas requiring further review", summary)
        self.assertNotIn("confirmed weaknesses", summary)

    def test_summary_reports_failed_sample_without_claiming_controls_malfunctioned(self):
        summary = build_executive_summary(
            "example.test", self.results, {"spf": "fail", "dkim": "pass", "dmarc": "pass"}
        )
        self.assertIn("checks recorded for the supplied email failed", summary)
        self.assertNotIn("functioning as intended", summary)

    def test_summary_identifies_each_inconclusive_sample_check_even_with_a_failure(self):
        cases = (
            ({"spf": "unknown", "dkim": "pass", "dmarc": "pass"},
             ("identify authorised sending systems",), ()),
            ({"spf": "pass", "dkim": "temperror", "dmarc": "pass"},
             ("verify the message's digital signature",), ()),
            ({"spf": "pass", "dkim": "pass", "dmarc": "unknown"},
             ("apply the domain's email authentication policy",), ()),
            ({"spf": "fail", "dkim": "unknown", "dmarc": "temperror"},
             ("verify the message's digital signature", "apply the domain's email authentication policy"),
             ("checks recorded for the supplied email failed",)),
        )
        for sample, checks, additional in cases:
            with self.subTest(sample=sample):
                summary = build_executive_summary("example.test", self.results, sample)
                for phrase in checks + additional:
                    self.assertIn(phrase, summary)
                if sample["spf"] == "fail":
                    self.assertNotIn("identify authorised sending systems", summary)

    def test_summary_handles_no_sample_and_non_enforcing_transport(self):
        self.results[3] = assess_mta_sts("v=STSv1; id=1", parse_mta_sts_policy(
            "version: STSv1\nmode: testing\nmx: mail.example.test\nmax_age: 86400"))
        self.results.append(assess_tls_rpt(["v=TLSRPTv1; rua=invalid"]))
        summary = build_executive_summary("example.test", self.results)
        self.assertIn("No email sample was supplied", summary)
        self.assertIn("not fully enforced", summary)
        self.assertIn("Reporting of email delivery security issues was not configured correctly", summary)

    def test_tls_rpt_summary_uses_consistent_configuration_labels(self):
        self.results[3] = assess_mta_sts("", parse_mta_sts_policy(""))
        for records, error, expected, assessment in (
            ([], None, "Not Present", "MISSING"),
            (["v=TLSRPTv1; rua=mailto:a@example.test"], None, "Present", "PRESENT"),
            (["v=TLSRPTv1; rua=invalid"], None, "Invalid", "INVALID"),
            ([], "timeout", "Unknown", "UNKNOWN"),
        ):
            with self.subTest(expected=expected):
                result = assess_tls_rpt(records, error)
                commentary = build_commentary("example.test", self.results + [result])
                self.assertIn(f"| TLS-RPT | {expected} |", commentary)
                self.assertIn("| MTA-STS | Not Present", commentary)
                self.assertEqual(result["assessment"], assessment)

    def test_tls_rpt_commentary_explains_purpose_and_publication_limit(self):
        tls_rpt = assess_tls_rpt(["v=TLSRPTv1; rua=mailto:a@example.test"])
        commentary = build_commentary("example.test", self.results + [tls_rpt])
        section = commentary.split("### SMTP TLS Reporting (TLS-RPT)", 1)[1]

        self.assertIn(
            "allows supporting sending mail servers to report TLS connection failures",
            section,
        )
        self.assertIn(
            "A valid TLS-RPT policy with at least one reporting destination was identified.",
            section,
        )
        self.assertIn(
            "Publication alone does not confirm that reports are delivered, reviewed, or acted upon.",
            section,
        )
        report = render_html("example.test", commentary, "", self.results + [tls_rpt], [])
        self.assertIn("<strong>Note:</strong>", report)

    def test_mta_sts_commentary_expands_transport_abbreviations(self):
        commentary = build_commentary("example.test", self.results)
        section = commentary.split("### Mail Transfer Agent Strict Transport Security", 1)[1]
        self.assertIn("Simple Mail Transfer Protocol (SMTP)", section)
        self.assertIn("Transport Layer Security (TLS)", section)

    def test_summary_highlights_weak_sender_protections_without_spoof_test(self):
        self.results[2] = assess_dmarc("v=DMARC1; p=none")
        summary = build_executive_summary(
            "example.test", self.results, {"spf": "pass", "dkim": "pass", "dmarc": "pass"}
        )
        self.assertIn("policy did not request that recipients block messages that failed verification", summary)
        self.assertIn("confirmed weaknesses", summary)

    def test_non_enforcing_policies_are_findings_and_have_actionable_guidance(self):
        self.results[2] = assess_dmarc("v=DMARC1; p=none")
        for mode in ("none", "testing"):
            with self.subTest(mode=mode):
                self.results[3] = assess_mta_sts("v=STSv1; id=1", parse_mta_sts_policy(
                    f"version: STSv1\nmode: {mode}\nmx: mail.example.test\nmax_age: 86400"))
                ids = [item["id"] for item in build_findings("example.test", self.results)]
                self.assertIn("monitoring-dmarc", ids)
                self.assertIn("non-enforcing-mta-sts", ids)
                recommendations = build_recommendations(self.results)
                self.assertIn("move towards quarantine or rejection", recommendations)
                self.assertIn("move to enforce mode", recommendations)
                self.assertNotIn("Maintain the current", recommendations)

    def test_invalid_and_broad_evidence_does_not_produce_secure_narratives(self):
        self.results[0] = assess_spf("v=spf1 ip4:0.0.0.0/0 -all")
        self.results[1] = assess_dkim("selector1", "v=DKIM1; p=", True)
        self.results[2] = assess_dmarc("v=DMARC1; p=none; p=reject")
        self.results[3] = assess_mta_sts("v=STSv1; id=1", parse_mta_sts_policy("mode: enforce"))
        ids = [item["id"] for item in build_findings("example.test", self.results)]
        for finding in ("broad-spf", "unconfirmed-dkim-key", "invalid-dmarc", "invalid-mta-sts"):
            self.assertIn(finding, ids)
        commentary = build_commentary("example.test", self.results)
        self.assertIn("broad allowance", commentary)
        self.assertIn("Unknown (invalid record)", commentary)
        self.assertIn("| MTA-STS | Unknown", commentary)
        self.assertNotIn("public key was successfully retrieved", commentary)
        self.assertNotIn("operate in enforcement mode", commentary)
        recommendations = build_recommendations(self.results)
        self.assertIn("specific authorised sending addresses", recommendations)
        self.assertIn("verify that their DKIM public keys are valid", recommendations)
        self.assertIn("invalid or duplicate DMARC", recommendations)

    def test_reduced_dmarc_policy_is_included_in_findings(self):
        self.results[2] = assess_dmarc("v=DMARC1; p=reject; t=y")
        ids = [item["id"] for item in build_findings("example.test", self.results)]
        self.assertIn("limited-dmarc", ids)
        self.assertNotIn("monitoring-dmarc", ids)
        self.results[2] = assess_dmarc("v=DMARC1; p=none; pct=101")
        ids = [item["id"] for item in build_findings("example.test", self.results)]
        self.assertIn("invalid-dmarc", ids)
        self.assertIn("monitoring-dmarc", ids)
        self.assertIn("move towards quarantine or rejection", build_recommendations(self.results))

    def test_weak_dkim_selector_is_formatted_and_its_risk_explained(self):
        self.results[1].update(key_assessment="WEAK", key_bits=1024, selector="selector1")
        commentary = build_commentary("example.test", self.results)
        recommendations = build_recommendations(self.results)
        self.assertIn("DKIM selector `selector1` uses a 1024-bit RSA public key", commentary)
        self.assertIn("forge signatures and impersonate the domain", commentary)
        self.assertIn("DKIM selector `selector1`", recommendations)
        report = render_html("example.test", commentary, recommendations, self.results, [])
        self.assertIn("<code>selector1</code>", report)

    def test_adequate_dkim_key_size_is_reported_in_summary_and_technical_details(self):
        commentary = build_commentary("example.test", self.results)

        self.assertIn("Selector Present (2048-bit RSA)", commentary)
        self.assertIn(
            "The RSA public key sizes for the identified selectors were as follows:\n\n"
            "- `selector1`: 2048-bit RSA public key.", commentary
        )
        self.assertNotIn("a corresponding public key was successfully retrieved", commentary)
        report = render_html("example.test", commentary, "", self.results, [])
        self.assertIn("2048-bit RSA", report)

    def test_dkim_key_list_groups_adequate_selectors_and_retains_weak_warning(self):
        self.results[1]["key_observations"] = [
            {"selector": "selector1", "key_assessment": "ADEQUATE", "key_bits": 2048},
            {"selector": "selector2", "key_assessment": "ADEQUATE", "key_bits": 2048},
            {"selector": "old", "key_assessment": "WEAK", "key_bits": 1024},
        ]
        commentary = build_commentary("example.test", self.results)
        self.assertIn(
            "- `selector1`: 2048-bit RSA public key.\n"
            "- `selector2`: 2048-bit RSA public key.", commentary
        )
        self.assertIn("DKIM selector `old` uses a 1024-bit RSA public key", commentary)

    def test_spf_policies_are_formatted_as_inline_code(self):
        for policy in ("-all", "~all", "+all"):
            with self.subTest(policy=policy):
                self.results[0] = assess_spf(f"v=spf1 {policy}")
                commentary = build_commentary("example.test", self.results)
                self.assertEqual(commentary.count(f"`{policy}`"), 2)
                report = render_html("example.test", commentary, "", self.results, [])
                self.assertEqual(report.count(f"<code>{policy}</code>"), 2)
                if policy == "+all":
                    self.assertIn("`+all`", build_recommendations(self.results))

    def test_dmarc_monitoring_explanation_follows_the_list_as_a_paragraph(self):
        for record in ("v=DMARC1; p=none", "v=DMARC1; p=none; rua=mailto:a@example.test"):
            with self.subTest(record=record):
                self.results[2] = assess_dmarc(record)
                commentary = build_commentary("example.test", self.results)
                self.assertIn("\n\nAlthough this configuration can provide visibility", commentary)
                report = render_html("example.test", commentary, "", self.results, [])
                self.assertIn("</ul>\n<p>Although this configuration", report)

    def test_reduced_dmarc_coverage_is_consistent_across_reports(self):
        cases = (
            ("p=reject; pct=0", "Reject", "pct", "ACCEPTABLE"),
            ("p=quarantine; pct=50", "Quarantine", "pct", "INSECURE"),
            ("p=reject; t=y", "Reject", "t=y", "ACCEPTABLE"),
        )
        for policy, configuration, indicator, status in cases:
            with self.subTest(policy=policy):
                self.results[2] = assess_dmarc(f"v=DMARC1; {policy}")
                commentary = build_commentary(
                    "example.test", self.results, spoof_result={"successful": True}
                )
                summary = build_executive_summary("example.test", self.results)
                recommendations = build_recommendations(self.results)
                self.assertIn(f"{configuration} (limited)", commentary)
                self.assertIn(indicator, commentary)
                self.assertIn("less restrictive", commentary)
                self.assertNotIn("monitoring-only policy", commentary)
                self.assertIn("receiving systems to apply less restrictive protection", summary)
                self.assertIn("confirmed weaknesses", summary)
                self.assertIn("DMARC sampling and testing", recommendations)
                report = render_html("example.test", commentary, recommendations, self.results, [])
                self.assertIn(f"<strong>{status}</strong>", report)
                self.assertIn(f"{configuration} (limited)", report)

    def test_invalid_dmarc_coverage_is_not_reported_as_enforced(self):
        self.results[2] = assess_dmarc("v=DMARC1; p=reject; pct=101")
        commentary = build_commentary("example.test", self.results, spoof_result={"successful": True})
        summary = build_executive_summary("example.test", self.results)
        self.assertIn("Reject (coverage unknown)", commentary)
        self.assertIn("coverage could not be determined", commentary)
        self.assertNotIn("101% of messages", commentary)
        self.assertIn("could not be confirmed", summary)
        self.assertIn("invalid or duplicated DMARC", build_recommendations(self.results))

    def test_spoofing_explanation_uses_observed_dmarc_policy_without_assuming_cause(self):
        for policy, expected in (
            ("none", "The DMARC policy is `p=none`"),
            ("reject", "requests rejection of messages that fail DMARC (`p=reject`)"),
            ("quarantine", "requests quarantine rather than rejection"),
        ):
            with self.subTest(policy=policy):
                self.results[2] = assess_dmarc(f"v=DMARC1; p={policy}")
                commentary = build_commentary(
                    "example.test", self.results, spoof_result={"successful": True}
                )
                spoof_section = commentary.split("### Controlled Spoofing Assessment", 1)[1]
                self.assertIn("SPF, DKIM and DMARC records were identified", spoof_section)
                self.assertIn(expected, spoof_section)
                self.assertIn("authentication results were not analysed", spoof_section)
                self.assertIn("determine why it was delivered", spoof_section)

    def test_spoofing_explanation_does_not_claim_missing_controls_are_present(self):
        self.results[0] = assess_spf("")
        self.results[2] = assess_dmarc("")
        commentary = build_commentary("example.test", self.results, spoof_result={"successful": True})
        spoof_section = commentary.split("### Controlled Spoofing Assessment", 1)[1]
        self.assertIn("Not all SPF, DKIM and DMARC controls could be confirmed", spoof_section)
        self.assertIn("No DMARC policy was identified", spoof_section)
        self.assertNotIn("records were identified", spoof_section)

    def test_unconfirmed_spoof_delivery_has_no_technical_section(self):
        for spoof_result in (None, {}, {"successful": False},
                             {"successful": False, "assessment": "REJECTED BY SMTP RELAY"}):
            with self.subTest(spoof_result=spoof_result):
                commentary = build_commentary("example.test", self.results, spoof_result=spoof_result)
                self.assertNotIn("### Controlled Spoofing Assessment", commentary)

    def test_unconfirmed_spoof_summary_distinguishes_relay_rejection(self):
        sample = {"spf": "pass", "dkim": "temperror"}
        submitted = build_executive_summary(
            "example.test", self.results, sample,
            {"successful": False, "assessment": "MESSAGE SUBMITTED"},
        )
        self.assertIn("incomplete or inconclusive for the check used to verify", submitted)
        self.assertIn("did not result in confirmed email delivery", submitted)
        self.assertIn("does not establish whether the recipient's security controls blocked", submitted)
        rejected = build_executive_summary(
            "example.test", self.results, sample,
            {"successful": False, "assessment": "REJECTED BY SMTP RELAY"},
        )
        self.assertIn("local mail relay rejected the controlled test message", rejected)
        self.assertIn("recipient's defences could not be assessed", rejected)
        self.assertNotIn("did not result in confirmed email delivery", rejected)


if __name__ == "__main__":
    unittest.main()
