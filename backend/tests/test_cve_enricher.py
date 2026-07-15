"""
Test CVEEnricher — CSV parsing, CPE matching, search, enrichment.

Uses minimal CSV fixture mimicking flying-coyote/nvd-csv format.
"""
import csv
import io

import pytest
from plugins.cve_enricher import CVEEntry, CVEEnricher, get_cve_enricher


# Minimal CSV fixture in nvd-csv format (19 columns)
CSV_FIXTURE = io.StringIO()
CSV_WRITER = csv.writer(CSV_FIXTURE)
CSV_WRITER.writerow([
    "cve_id", "assigner_short_name", "date_published", "date_updated", "title",
    "description_en", "cvss_version", "cvss_base_score", "cvss_vector", "cvss_source",
    "cwe_ids_all", "cisa_kev", "kev_date_added", "ssvc_exploitation",
    "ssvc_automatable", "ssvc_technical_impact", "vendors", "products", "cpes",
])
CSV_WRITER.writerow([
    "CVE-2024-0001", "nginx", "2024-01-15", "", "nginx RCE",
    "nginx vulnerability allowing remote code execution via crafted HTTP request",
    "3.1", "9.8", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "cna",
    "CWE-94", "1", "2024-01-20", "active",
    "yes", "total", "nginx", "nginx",
    "cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*",
])
CSV_WRITER.writerow([
    "CVE-2024-0002", "apache", "2024-02-20", "", "Tomcat info disclosure",
    "Apache Tomcat information disclosure via default error pages",
    "2.0", "5.0", "CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:N/A:N", "cna",
    "CWE-200", "0", "", "none",
    "", "", "apache", "tomcat",
    "cpe:2.3:a:apache:tomcat:10.1.0:*:*:*:*:*:*:*",
])
CSV_WRITER.writerow([
    "CVE-2024-0003", "wordpress", "2024-03-10", "", "WordPress upload RCE",
    "WordPress plugin arbitrary file upload leading to remote code execution",
    "3.1", "7.2", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "cna",
    "CWE-434", "0", "", "poc",
    "", "", "wordpress", "wordpress",
    "cpe:2.3:a:wordpress:wordpress:6.4.0:*:*:*:*:*:*:*",
])
CSV_FIXTURE.seek(0)


@pytest.fixture
def enricher():
    CSV_FIXTURE.seek(0)
    e = CVEEnricher()
    e._index_csv(CSV_FIXTURE)
    e._initialized = True
    return e


class TestCVEEntry:
    def test_to_summary(self):
        entry = CVEEntry(
            cve_id="CVE-2024-0001",
            description="nginx RCE vulnerability",
            cvss_score=9.8,
            cvss_severity="CRITICAL",
        )
        s = entry.to_summary()
        assert "CVE-2024-0001" in s
        assert "9.8" in s
        assert "CRITICAL" in s


class TestSeverityFromScore:
    def test_critical(self):
        from plugins.cve_enricher import _severity_from_score
        assert _severity_from_score(9.8) == "CRITICAL"
        assert _severity_from_score(9.0) == "CRITICAL"

    def test_high(self):
        from plugins.cve_enricher import _severity_from_score
        assert _severity_from_score(7.2) == "HIGH"
        assert _severity_from_score(7.0) == "HIGH"

    def test_medium(self):
        from plugins.cve_enricher import _severity_from_score
        assert _severity_from_score(5.0) == "MEDIUM"
        assert _severity_from_score(4.0) == "MEDIUM"

    def test_low(self):
        from plugins.cve_enricher import _severity_from_score
        assert _severity_from_score(3.0) == "LOW"
        assert _severity_from_score(0.1) == "LOW"

    def test_none(self):
        from plugins.cve_enricher import _severity_from_score
        assert _severity_from_score(0.0) == "NONE"


class TestExploitFromSSVC:
    def test_active(self):
        from plugins.cve_enricher import _exploit_from_ssvc
        assert _exploit_from_ssvc("active", "0") == "high"

    def test_kev_flag(self):
        from plugins.cve_enricher import _exploit_from_ssvc
        assert _exploit_from_ssvc("none", "1") == "high"

    def test_poc(self):
        from plugins.cve_enricher import _exploit_from_ssvc
        assert _exploit_from_ssvc("poc", "0") == "functional"

    def test_unproven(self):
        from plugins.cve_enricher import _exploit_from_ssvc
        assert _exploit_from_ssvc("none", "0") == "unproven"
        assert _exploit_from_ssvc("", "") == "unproven"


class TestCSVParsing:
    def test_indexes_cves(self, enricher):
        assert len(enricher._cve_index) == 3
        assert "CVE-2024-0001" in enricher._cve_index
        assert "CVE-2024-0002" in enricher._cve_index
        assert "CVE-2024-0003" in enricher._cve_index

    def test_cvss_score_parsed(self, enricher):
        entry = enricher._cve_index["CVE-2024-0001"]
        assert entry.cvss_score == 9.8
        assert entry.cvss_severity == "CRITICAL"

    def test_exploit_maturity_active(self, enricher):
        entry = enricher._cve_index["CVE-2024-0001"]
        assert entry.exploit_maturity == "high"  # KEV + active

    def test_exploit_maturity_poc(self, enricher):
        entry = enricher._cve_index["CVE-2024-0003"]
        assert entry.exploit_maturity == "functional"  # SSVC poc

    def test_cpe_strings_extracted(self, enricher):
        entry = enricher._cve_index["CVE-2024-0001"]
        assert any("nginx" in cpe for cpe in entry.cpe_strings)

    def test_v2_cvss_score(self, enricher):
        entry = enricher._cve_index["CVE-2024-0002"]
        assert entry.cvss_score == 5.0
        assert entry.cvss_severity == "MEDIUM"


class TestEnrichFromCpe:
    def test_match_by_cpe(self, enricher):
        results = enricher.enrich_from_cpe("cpe:/a:nginx:nginx:1.24.0")
        assert len(results) >= 1
        assert results[0].cve_id == "CVE-2024-0001"

    def test_no_match(self, enricher):
        results = enricher.enrich_from_cpe("cpe:/a:unknown:thing:1.0")
        assert results == []


class TestEnrichFromTech:
    def test_match_by_framework(self, enricher):
        results = enricher.enrich_from_tech("nginx")
        assert len(results) >= 1
        assert results[0].cve_id == "CVE-2024-0001"

    def test_no_match(self, enricher):
        results = enricher.enrich_from_tech("unknown_framework")
        assert results == []


class TestSearch:
    def test_keyword_search(self, enricher):
        results = enricher.search("nginx")
        assert len(results) >= 1
        assert results[0].cve_id == "CVE-2024-0001"

    def test_no_results(self, enricher):
        results = enricher.search("zzzz_nonexistent_zzzz")
        assert results == []

    def test_results_sorted_by_cvss(self, enricher):
        results = enricher.search("remote")
        assert len(results) >= 2
        assert results[0].cvss_score >= results[-1].cvss_score

    def test_not_initialized_returns_empty(self):
        e = CVEEnricher()
        assert e.search("anything") == []


class TestEnrichVulnerability:
    def test_adds_cvss_and_exploit_info(self, enricher):
        vuln = {"cve": "CVE-2024-0001", "name": "nginx RCE", "description": ""}
        enriched = enricher.enrich_vulnerability(vuln)
        assert enriched["cvss_score"] == 9.8
        assert enriched["cvss_severity"] == "CRITICAL"
        assert enriched["exploit_maturity"] == "high"
        assert "nginx" in enriched["affected_versions"]

    def test_keeps_original_description(self, enricher):
        vuln = {"cve": "CVE-2024-0001", "name": "test", "description": "custom desc"}
        enriched = enricher.enrich_vulnerability(vuln)
        assert enriched["description"] == "custom desc"

    def test_no_cve_id_returns_unchanged(self, enricher):
        vuln = {"name": "unknown vuln"}
        enriched = enricher.enrich_vulnerability(vuln)
        assert "cvss_score" not in enriched


class TestSingleton:
    def test_get_cve_enricher_returns_same_instance(self):
        e1 = get_cve_enricher()
        e2 = get_cve_enricher()
        assert e1 is e2
