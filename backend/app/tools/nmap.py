"""nmap recon wrapper.

Host-level reconnaissance: which ports are open and what services/versions run on
them. nmap is installed at a pinned version (backend/Dockerfile). Scans run as a
non-root TCP connect scan (`-sT`, no raw sockets) with service/version detection but
NO heavy NSE vuln scripts. Callers MUST go through `ToolWrapper.run()` so the scope
guard applies.

MODELLING: an nmap result is `host:port/service`, not an HTTP endpoint. These findings
set the recon `service` locator (never `endpoint`), carry the recon `type` `open_port`,
and are ignored by the correlation engine, which only joins HTTP/source findings.
"""

import logging
import subprocess
from uuid import UUID
from xml.etree import ElementTree
from urllib.parse import urlsplit

from app.core.config import get_settings
from app.core.findings import Finding, Severity, Source
from app.tools.base import Target, ToolWrapper

log = logging.getLogger(__name__)

RECON_TYPE = "open_port"  # a recon class the correlation engine ignores


class NmapError(RuntimeError):
    pass


def _service_str(host: str, portid: str, proto: str, name: str) -> str:
    svc = f"{host}:{portid}/{proto}"
    return f"{svc} {name}".strip() if name else svc


def parse_nmap_xml(xml: str, host: str, scan_id: UUID, tool: str = "nmap") -> list[Finding]:
    """Pure: nmap -oX output -> one informational Finding per open port."""
    try:
        root = ElementTree.fromstring(xml)
    except ElementTree.ParseError as exc:
        raise NmapError(f"could not parse nmap XML: {exc}") from exc

    findings: list[Finding] = []
    for port in root.iterfind(".//port"):
        state = port.find("state")
        if state is None or state.get("state") != "open":
            continue
        portid = port.get("portid", "")
        proto = port.get("protocol", "tcp")
        svc = port.find("service")
        name = svc.get("name", "") if svc is not None else ""
        product = svc.get("product", "") if svc is not None else ""
        version = svc.get("version", "") if svc is not None else ""

        banner = " ".join(p for p in (product, version) if p)
        evidence = f"open {proto}/{portid} {name}".strip()
        if banner:
            evidence += f" ({banner})"
        findings.append(
            Finding(
                scan_id=scan_id,
                type=RECON_TYPE,
                source=Source.BLACKBOX,
                tool=tool,
                service=_service_str(host, portid, proto, name),
                severity=Severity.INFO,
                confidence=0.5,
                evidence=evidence,
                raw={
                    "port": portid, "protocol": proto, "state": "open",
                    "service": name, "product": product, "version": version,
                },
            )
        )
    return findings


class NmapWrapper(ToolWrapper):
    name = "nmap"
    source = Source.BLACKBOX

    def __init__(self, top_ports: int | None = None, timeout_s: int | None = None) -> None:
        settings = get_settings()
        self.top_ports = top_ports or settings.nmap_top_ports
        self.timeout_s = timeout_s or settings.nmap_timeout_s

    def _run(self, target: Target, scan_id: UUID) -> list[Finding]:
        assert target.base_url  # guaranteed by ToolWrapper.run()
        host = urlsplit(target.base_url).hostname or target.base_url
        cmd = [
            "nmap",
            "-sT",  # TCP connect scan: no raw sockets, works unprivileged
            "-sV",  # service/version detection
            "-Pn",  # skip host discovery (the lab host is up; ICMP needs root)
            "--top-ports", str(self.top_ports),
            "-oX", "-",  # XML to stdout
            host,
        ]
        self.commands.append(" ".join(cmd))
        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=self.timeout_s, check=False
            )
        except subprocess.TimeoutExpired as exc:
            raise NmapError(f"nmap timed out after {self.timeout_s}s") from exc
        if proc.returncode != 0:
            raise NmapError(f"nmap exited {proc.returncode}: {proc.stderr.strip()[-2000:]}")
        findings = parse_nmap_xml(proc.stdout, host, scan_id, tool=self.name)
        log.info("nmap: %s open ports on %s", len(findings), host)
        return findings
