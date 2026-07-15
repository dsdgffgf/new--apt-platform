"""
CVE vulnerability enricher — CSV-based, no API dependency.

Reads CVE CSV shards from flying-coyote/nvd-csv (daily refreshed, ~340K CVEs).
Format: 19-column CSV with CVSS, CPE, SSVC, KEV fields.

First startup builds in-memory indexes from CSV (~15s), then pickles them.
Subsequent startups load from pickle (~2s) unless CSV shards are newer.
"""
import csv
import pickle
import re
import sys

csv.field_size_limit(2147483647)  # max 32-bit signed int, safe on Windows
from pathlib import Path
from typing import Any, ClassVar, Dict, List, Optional, Tuple

from loguru import logger
from pydantic import BaseModel, Field


# ═══════════════════════════════════════════════════════════════════════════════
# Data models
# ═══════════════════════════════════════════════════════════════════════════════

class CVEEntry(BaseModel):
    cve_id: str
    description: str = ""
    cvss_score: float = 0.0
    cvss_severity: str = ""   # CRITICAL / HIGH / MEDIUM / LOW / NONE
    exploit_maturity: str = ""  # high / functional / poc / unproven
    affected_versions: List[str] = Field(default_factory=list)
    fix_references: List[str] = Field(default_factory=list)
    published_date: str = ""
    cpe_strings: List[str] = Field(default_factory=list)

    def to_summary(self) -> str:
        return (
            f"[{self.cve_id}] CVSS:{self.cvss_score:.1f} ({self.cvss_severity}) "
            f"— {self.description[:200]}"
        )

    def to_summary_dict(self) -> dict:
        return {
            "cve_id": self.cve_id,
            "cvss_score": self.cvss_score,
            "cvss_severity": self.cvss_severity,
            "description": self.description[:300],
            "exploit_maturity": self.exploit_maturity,
            "fix_references": self.fix_references[:5],
            "published_date": self.published_date,
        }


# ═══════════════════════════════════════════════════════════════════════════════
# CVEEnricher
# ═══════════════════════════════════════════════════════════════════════════════

CSV_SHARDS: ClassVar[List[str]] = [
    "cve_2022_and_before.csv",
    "cve_2023_to_2025.csv",
    "cve_2026_to_now.csv",
]


def _severity_from_score(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return "NONE"


def _exploit_from_ssvc(ssvc: str, kev: str) -> str:
    """Map SSVC + KEV to exploit maturity."""
    if ssvc == "active" or kev == "1":
        return "high"
    if ssvc == "poc":
        return "functional"
    if ssvc == "none":
        return "unproven"
    return "unproven"


class CVEEnricher:
    """Reads CVE CSV shards, builds in-memory indexes, provides lookup."""

    CACHE_DIR: ClassVar[Path] = Path("data/nvd")

    def __init__(self) -> None:
        self._cve_index: Dict[str, CVEEntry] = {}
        self._cpe_index: Dict[str, List[str]] = {}
        self._keyword_index: Dict[str, List[str]] = {}
        self._initialized = False

    # ── initialization ──────────────────────────────────────────────────

    async def initialize(self, api_key: str = "") -> None:
        """Build in-memory indexes from CSV shards, or load from pickle cache."""
        self.CACHE_DIR.mkdir(parents=True, exist_ok=True)
        pickle_path = self.CACHE_DIR / "cve_index.pkl"

        if self._load_cache(pickle_path):
            self._initialized = True
            return

        for shard in CSV_SHARDS:
            shard_path = self.CACHE_DIR / shard
            if not shard_path.exists():
                logger.warning(f"[cve] shard not found: {shard}")
                continue
            try:
                self._index_csv(shard_path)
            except Exception as exc:
                logger.warning(f"[cve] failed to index {shard}: {exc}")

        self._initialized = True
        logger.info(f"[cve] indexed {len(self._cve_index)} CVEs from CSV shards")

        self._dump_cache(pickle_path)

    def _load_cache(self, pickle_path: Path) -> bool:
        """Return True if pickle cache is present and newer than all CSV shards."""
        if not pickle_path.exists():
            return False
        pickle_mtime = pickle_path.stat().st_mtime
        for shard in CSV_SHARDS:
            shard_path = self.CACHE_DIR / shard
            if shard_path.exists() and shard_path.stat().st_mtime > pickle_mtime:
                logger.info("[cve] CSV shard newer than cache, rebuilding")
                return False
        try:
            data: Tuple[Dict, Dict, Dict] = pickle.loads(pickle_path.read_bytes())
            self._cve_index = data[0]
            self._cpe_index = data[1]
            self._keyword_index = data[2]
            logger.info(f"[cve] loaded {len(self._cve_index)} CVEs from pickle cache")
            return True
        except Exception as exc:
            logger.warning(f"[cve] failed to load cache: {exc}")
            return False

    def _dump_cache(self, pickle_path: Path) -> None:
        try:
            pickle_path.write_bytes(pickle.dumps(
                (self._cve_index, self._cpe_index, self._keyword_index),
                protocol=pickle.HIGHEST_PROTOCOL,
            ))
            logger.debug(f"[cve] cache saved ({pickle_path.stat().st_size / 1024 / 1024:.0f}MB)")
        except Exception as exc:
            logger.warning(f"[cve] failed to save cache: {exc}")

    def _index_csv(self, source: Path | object) -> None:
        """Parse one CSV shard and populate in-memory indexes.

        Accepts a Path (file) or a file-like object (e.g., StringIO for tests).
        """
        if isinstance(source, Path):
            f = open(source, "r", encoding="utf-8", newline="")
            close_after = True
        else:
            f = source
            close_after = False
        try:
            reader = csv.DictReader(f)
            for row in reader:
                cve_id = row.get("cve_id", "").strip()
                if not cve_id:
                    continue

                try:
                    cvss_score = float(row.get("cvss_base_score", "0") or "0")
                except (ValueError, TypeError):
                    cvss_score = 0.0

                cpes_raw = row.get("cpes", "")
                cpe_strings = [c.strip() for c in cpes_raw.split("|") if c.strip()]

                entry = CVEEntry(
                    cve_id=cve_id,
                    description=row.get("description_en", "")[:300],
                    cvss_score=cvss_score,
                    cvss_severity=_severity_from_score(cvss_score),
                    exploit_maturity=_exploit_from_ssvc(
                        row.get("ssvc_exploitation", ""),
                        row.get("cisa_kev", "0"),
                    ),
                    affected_versions=cpe_strings.copy(),
                    published_date=row.get("date_published", ""),
                    cpe_strings=cpe_strings,
                )
                self._cve_index[cve_id] = entry

                # CPE index: vendor:product → [CVE-IDs]
                for cpe in cpe_strings:
                    parts = cpe.split(":")
                    if len(parts) > 4:
                        vp = f"{parts[3]}:{parts[4]}" if parts[3] and parts[4] else ""
                        if vp:
                            self._cpe_index.setdefault(vp, []).append(cve_id)

                # Keyword index (4+ letter words from description)
                words = re.findall(r"[a-zA-Z]{4,}", entry.description.lower())
                for w in set(words):
                    self._keyword_index.setdefault(w, []).append(cve_id)
        finally:
            if close_after:
                f.close()

        if isinstance(source, Path):
            logger.debug(f"[cve] indexed shard {source.name}: {source.stat().st_size / 1024 / 1024:.0f}MB")

    # ── lookup API ───────────────────────────────────────────────────────

    def enrich_from_cpe(self, cpe_string: str) -> List[CVEEntry]:
        results: List[CVEEntry] = []
        parts = cpe_string.replace("cpe:/", "").replace("cpe:2.3:", "").split(":")
        cleaned = [p for p in parts if p not in ("a", "h", "o", "*", "-", "")]
        if len(cleaned) >= 2:
            vp = f"{cleaned[0]}:{cleaned[1]}"
            cve_ids = self._cpe_index.get(vp, [])
            for cid in cve_ids:
                if cid in self._cve_index:
                    results.append(self._cve_index[cid])
        return results

    _TECH_ALIASES: ClassVar[Dict[str, List[str]]] = {
        "apache": ["apache"],
        "httpd": ["http_server", "httpd"],
        "php": ["php"],
        "nginx": ["nginx"],
        "mysql": ["mysql", "mariadb"],
        "mariadb": ["mysql", "mariadb"],
        "postgresql": ["postgresql"],
        "tomcat": ["tomcat"],
        "iis": ["iis", "internet_information_server"],
        "openssh": ["openssh", "ssh"],
        "wordpress": ["wordpress"],
        "drupal": ["drupal"],
        "django": ["django"],
    }

    def enrich_from_tech(self, framework: str, version: str = "") -> List[CVEEntry]:
        results: List[CVEEntry] = []
        framework_lower = framework.lower()

        # Auto-extract version from framework string if not provided
        if not version:
            ver_match = re.search(r"(\d+\.\d+(?:\.\d+)?)", framework)
            if ver_match:
                version = ver_match.group(1)

        # Split into non-version word tokens (exclude pure version numbers)
        words: list[str] = []
        for w in framework_lower.replace("/", " ").replace("_", " ").split():
            w = w.strip(":. ")
            if w and len(w) > 1 and not re.match(r"^\d+(?:\.\d+)*$", w):
                words.append(w)

        for vp, cve_ids in self._cpe_index.items():
            vp_lower = vp.lower()
            # Require ALL non-version words to match the CPE key (vendor:product).
            # "Apache httpd" matches "apache:http_server" (httpd→http_server alias)
            # but NOT "apache:tomcat" (httpd has no match in apache:tomcat).
            all_match = True
            for w in words:
                found = w in vp_lower
                if not found:
                    aliases = self._TECH_ALIASES.get(w, [w])
                    found = any(a in vp_lower for a in aliases)
                if not found:
                    all_match = False
                    break

            if all_match and words:
                for cid in cve_ids:
                    if cid in self._cve_index:
                        entry = self._cve_index[cid]
                        if not version or any(
                            version.lower() in av.lower() for av in entry.affected_versions
                        ):
                            results.append(entry)
        return results

    def search(self, query: str) -> List[CVEEntry]:
        if not self._initialized:
            return []
        query_lower = query.lower()
        results: List[CVEEntry] = []
        seen: set = set()
        for keyword, cve_ids in self._keyword_index.items():
            if query_lower in keyword:
                for cid in cve_ids[:10]:
                    if cid not in seen and cid in self._cve_index:
                        seen.add(cid)
                        results.append(self._cve_index[cid])
        return sorted(results, key=lambda e: e.cvss_score, reverse=True)[:20]

    def enrich_vulnerability(self, vuln: Dict[str, Any]) -> Dict[str, Any]:
        cve_id = vuln.get("cve", "")
        if cve_id and cve_id in self._cve_index:
            entry = self._cve_index[cve_id]
            vuln["cvss_score"] = entry.cvss_score
            vuln["cvss_severity"] = entry.cvss_severity
            vuln["exploit_maturity"] = entry.exploit_maturity
            vuln["published_date"] = entry.published_date
            vuln["affected_versions"] = "|".join(entry.affected_versions[:20]) if entry.affected_versions else ""
            vuln["fix_references"] = "|".join(entry.fix_references[:10]) if entry.fix_references else ""
            if not vuln.get("description"):
                vuln["description"] = entry.description[:500]
        return vuln


# ═══════════════════════════════════════════════════════════════════════════════
# Singleton
# ═══════════════════════════════════════════════════════════════════════════════

_cve_enricher: Optional[CVEEnricher] = None


def get_cve_enricher() -> CVEEnricher:
    global _cve_enricher
    if _cve_enricher is None:
        _cve_enricher = CVEEnricher()
    return _cve_enricher
