"""
Unit tests for tools — nmap XML parsing, password dictionary generation.
"""
import xml.etree.ElementTree as ET

import pytest
from tools.nmap_tool import NmapTool
from plugins.credential_spray import PasswordDictGenerator


SAMPLE_NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="10.0.0.1" addrtype="ipv4"/>
    <hostnames><hostname name="web01" type="user"/></hostnames>
    <os><osmatch name="Linux 3.x"/></os>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="8.9"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http" product="nginx" version="1.24"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="closed"/>
        <service name="https"/>
      </port>
    </ports>
  </host>
</nmaprun>"""


class TestNmapXMLParsing:
    def test_parse_valid_xml(self):
        result = NmapTool._parse_xml(SAMPLE_NMAP_XML)
        assert len(result["hosts"]) == 1
        host = result["hosts"][0]
        assert host["addresses"][0]["addr"] == "10.0.0.1"
        assert host["hostnames"][0]["name"] == "web01"
        assert host["os_matches"][0]["name"] == "Linux 3.x"
        assert len(host["ports"]) == 3

    def test_port_service_is_dict(self):
        """The service field is a dict with name/product/version keys."""
        result = NmapTool._parse_xml(SAMPLE_NMAP_XML)
        ssh_port = next(p for p in result["hosts"][0]["ports"] if p["port"] == "22")
        assert isinstance(ssh_port["service"], dict)
        assert ssh_port["service"]["name"] == "ssh"
        assert ssh_port["service"]["product"] == "OpenSSH"
        assert ssh_port["service"]["version"] == "8.9"

    def test_port_state(self):
        result = NmapTool._parse_xml(SAMPLE_NMAP_XML)
        closed_port = next(p for p in result["hosts"][0]["ports"] if p["port"] == "443")
        assert closed_port["state"] == "closed"

    def test_empty_xml_raises_parse_error(self):
        with pytest.raises(ET.ParseError):
            NmapTool._parse_xml("")


class TestPasswordDictGenerator:
    def test_generates_common_passwords(self):
        passwords = PasswordDictGenerator.generate()
        assert "admin" in passwords
        assert "password" in passwords
        assert "123456" in passwords

    def test_with_company(self):
        passwords = PasswordDictGenerator.generate(company="acme")
        assert any("acme" in p.lower() for p in passwords)

    def test_with_year(self):
        passwords = PasswordDictGenerator.generate(year=2024)
        assert any("2024" in p for p in passwords)

    def test_deduplication(self):
        passwords = PasswordDictGenerator.generate()
        assert len(passwords) == len(set(passwords))

    def test_no_common_when_false(self):
        passwords = PasswordDictGenerator.generate(include_common=False)
        assert "admin" not in passwords

    def test_keywords_appear(self):
        passwords = PasswordDictGenerator.generate(keywords=["portal", "vpn"])
        assert any("portal" in p.lower() for p in passwords)
        assert any("vpn" in p.lower() for p in passwords)

    def test_count_exceeds_500(self):
        passwords = PasswordDictGenerator.generate(include_common=True)
        assert len(passwords) >= 500

    def test_chinese_passwords_present(self):
        passwords = PasswordDictGenerator.generate(include_common=True)
        assert "admin888" in passwords
        assert "woaini" in passwords
        assert "5201314" in passwords

    def test_industry_finance_keywords(self):
        passwords = PasswordDictGenerator.generate_contextual(industry="finance")
        assert len(passwords) > 0
        assert any("swift" in p.lower() for p in passwords) or any("bank" in p.lower() for p in passwords)

    def test_industry_healthcare_keywords(self):
        passwords = PasswordDictGenerator.generate_contextual(industry="healthcare")
        assert any("hipaa" in p.lower() for p in passwords) or any("med" in p.lower() for p in passwords)

    def test_generate_contextual_combines_with_base(self):
        passwords = PasswordDictGenerator.generate_contextual(
            protocol="ssh", company="testcorp", industry="finance",
        )
        assert len(passwords) > 0
        assert "ec2-user" in passwords  # protocol default

    def test_protocol_ssh_defaults(self):
        passwords = PasswordDictGenerator.generate_contextual(protocol="ssh")
        assert "root" in passwords
        assert "ec2-user" in passwords

    def test_protocol_mysql_defaults(self):
        passwords = PasswordDictGenerator.generate_contextual(protocol="mysql")
        assert "root" in passwords
        assert "dba" in passwords
