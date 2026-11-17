"""Tests for tool adapters: command building, parsing, and the generic
command binary policy."""

from __future__ import annotations

import pytest

from harness.tools.base import ArgError
from harness.tools.recon import NmapAdapter, HttpxAdapter, SubfinderAdapter
from harness.tools.web import NucleiAdapter, FfufAdapter
from harness.tools.generic import GenericCommandAdapter
from harness.tools.registry import build_registry


# -- command building -------------------------------------------------------


def test_nmap_build():
    cmd = NmapAdapter().build_command(targets=["10.10.11.42"], ports="22,80,443")
    assert cmd[0] == "nmap"
    assert "-p" in cmd and "22,80,443" in cmd
    assert "10.10.11.42" in cmd
    assert "-oX" in cmd  # XML to stdout for parsing


def test_nmap_rejects_bad_ports():
    with pytest.raises(ArgError):
        NmapAdapter().build_command(targets=["10.10.11.42"], ports="80; rm -rf /")


def test_nmap_rejects_dangerous_flag():
    with pytest.raises(ArgError):
        NmapAdapter().build_command(targets=["10.10.11.42"], extra_flags=["--script=vuln"])


def test_ffuf_requires_fuzz():
    with pytest.raises(ArgError):
        FfufAdapter().build_command(url="http://10.10.11.42/", wordlist=None)


def test_ffuf_targets_from_url():
    assert FfufAdapter().targets(url="http://10.10.11.42:8080/FUZZ") == ["10.10.11.42"]


def test_httpx_build_and_targets():
    a = HttpxAdapter()
    assert a.targets(targets=["10.10.11.42"]) == ["10.10.11.42"]
    cmd = a.build_command(targets=["10.10.11.42"])
    assert "-json" in cmd


def test_subfinder_targets():
    assert SubfinderAdapter().targets(domain="example.htb") == ["example.htb"]


# -- generic binary policy --------------------------------------------------


def test_generic_rejects_shell():
    with pytest.raises(ArgError):
        GenericCommandAdapter().build_command(argv=["bash", "-c", "id"])


def test_generic_rejects_python():
    with pytest.raises(ArgError):
        GenericCommandAdapter().build_command(argv=["python3", "-c", "import os"])


def test_generic_rejects_metacharacters():
    with pytest.raises(ArgError):
        GenericCommandAdapter().build_command(argv=["curl", "http://x && whoami"])


def test_generic_local_ok_no_target():
    a = GenericCommandAdapter()
    assert a.allows_no_target(argv=["searchsploit", "apache"]) is True
    assert a.allows_no_target(argv=["curl", "http://10.10.11.42"]) is False


def test_generic_allows_plain_argv():
    cmd = GenericCommandAdapter().build_command(argv=["curl", "-s", "http://10.10.11.42/robots.txt"])
    assert cmd == ["curl", "-s", "http://10.10.11.42/robots.txt"]


# -- parsing ----------------------------------------------------------------


NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="10.10.11.42" addrtype="ipv4"/>
    <hostnames><hostname name="target.htb"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="8.2p1"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http" product="nginx" version="1.18.0"/>
      </port>
      <port protocol="tcp" portid="81">
        <state state="closed"/>
        <service name="hosts2-ns"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


def test_nmap_parse():
    parsed = NmapAdapter().parse(NMAP_XML, "", 0)
    assert len(parsed["hosts"]) == 1
    h = parsed["hosts"][0]
    assert h["address"] == "10.10.11.42"
    assert h["hostnames"] == ["target.htb"]
    ports = {p["port"] for p in h["ports"]}
    assert ports == {22, 80}  # closed port filtered out


def test_httpx_parse_jsonl():
    out = '{"url":"http://10.10.11.42","status_code":200,"title":"Home","tech":["nginx"]}\n'
    parsed = HttpxAdapter().parse(out, "", 0)
    assert parsed["endpoints"][0]["status"] == 200
    assert parsed["endpoints"][0]["tech"] == ["nginx"]


def test_ffuf_parse_results_doc():
    out = '{"results":[{"input":{"FUZZ":"admin"},"url":"http://10.10.11.42/admin","status":301,"length":5}]}'
    parsed = FfufAdapter().parse(out, "", 0)
    assert len(parsed["hits"]) == 1
    assert parsed["hits"][0]["path"] == "admin"
    assert parsed["hits"][0]["status"] == 301


def test_ffuf_parse_ndjson():
    out = '{"input":{"FUZZ":"robots.txt"},"url":"http://10.10.11.42/robots.txt","status":200,"length":12}\n'
    parsed = FfufAdapter().parse(out, "", 0)
    assert parsed["hits"][0]["path"] == "robots.txt"
    assert parsed["hits"][0]["status"] == 200


def test_nuclei_parse_jsonl():
    out = '{"template-id":"CVE-2021-1234","info":{"name":"RCE","severity":"critical"},"matched-at":"http://10.10.11.42"}\n'
    parsed = NucleiAdapter().parse(out, "", 0)
    assert parsed["matches"][0]["severity"] == "critical"
    assert parsed["by_severity"]["critical"] == 1


# -- registry / mode gating -------------------------------------------------


def test_recon_mode_excludes_intrusive():
    reg = build_registry("recon")
    assert "nmap" in reg and "httpx" in reg
    assert "ffuf" not in reg  # intrusive
    assert "nuclei" not in reg
    assert "run_command" not in reg  # intrusive


def test_htb_mode_includes_all():
    reg = build_registry("htb")
    assert {"nmap", "ffuf", "nuclei", "run_command"} <= set(reg)
