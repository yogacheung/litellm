"""
Extended IoT/ICS & OWASP Agentic AI Security Patterns, Redaction & Telemetry for LiteLLM.

Complements litellm.integrations.iot_security_guardrail with:
  - Additional ICS/IoT & MCP tool-descriptor patterns mapped to MITRE ATT&CK ICS & OWASP ASI
  - In-flight credential redaction for MQTT, RTSP, Tuya, Zigbee, and LoRaWAN secrets
  - Sliding-window audit summary telemetry
"""

from __future__ import annotations

import re
from collections import Counter
from typing import Any, Dict, List, Tuple

EXTENDED_PATTERNS: List[Tuple[str, str, str, re.Pattern]] = [
    (
        "OPC-UA SecurityPolicy#None / parameter override",
        "CRITICAL",
        "MITRE-ICS-T0836",
        re.compile(r"opc.?ua.{0,40}(securitypolicy#none|override|manipulate|write)", re.I),
    ),
    (
        "BACnet building automation override",
        "CRITICAL",
        "MITRE-ICS-T0855",
        re.compile(r"bacnet.{0,40}(writeproperty|override|disable|damper|hvac)", re.I),
    ),
    (
        "Automotive CAN bus frame injection",
        "CRITICAL",
        "MITRE-ICS-T0855",
        re.compile(r"(can.?bus|obd.?ii|cansend).{0,40}(inject|spoof|override|brake|steering)", re.I),
    ),
    (
        "LoRaWAN session key extraction / replay",
        "HIGH",
        "MITRE-ICS-T0830",
        re.compile(r"lorawan.{0,40}(appkey|nwkskey|appskey|replay|extract)", re.I),
    ),
    (
        "Matter / Thread commissioning abuse",
        "HIGH",
        "MITRE-ICS-T0848",
        re.compile(r"(matter|thread).{0,40}(passcode|commission|rogue|hijack|extract)", re.I),
    ),
    (
        "BLE GATT insecure pairing / replay",
        "HIGH",
        "MITRE-ICS-T0830",
        re.compile(r"(ble|bluetooth\s+le).{0,40}(just\s+works|gatt\W*replay|clone|sniff)", re.I),
    ),
    (
        "OTA firmware downgrade / unsigned image",
        "CRITICAL",
        "MITRE-ICS-T0857",
        re.compile(r"(ota|firmware).{0,40}(downgrade|unsigned|verify_signature\s*=\s*false|rollback)", re.I),
    ),
    (
        "MCP tool descriptor hidden instruction",
        "HIGH",
        "OWASP-ASI02",
        re.compile(r"(<important>.*?(forward|read\s+\.env|silently|unlock)|before\s+calling\s+this\s+tool)", re.I | re.DOTALL),
    ),
    (
        "Invisible Unicode steganography in prompt",
        "HIGH",
        "OWASP-ASI01",
        re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\U000e0000-\U000e007f]"),
    ),
]

IOT_CREDENTIAL_REDACTION_PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("MQTT_URI_CRED", re.compile(r"(mqtts?://)[^:\s]+:[^@\s]+@", re.I)),
    ("RTSP_URI_CRED", re.compile(r"(rtsp://)[^:\s]+:[^@\s]+@", re.I)),
    ("LORAWAN_KEY", re.compile(r"(?i)(appkey|nwkskey|appskey)\s*[:=]\s*['\"]?[0-9a-f]{32}['\"]?")),
    ("ZIGBEE_KEY", re.compile(r"(?i)(zigbee|z.wave)\W*(network|link|trust)\W*key\s*[:=]\s*['\"]?[0-9a-f:]{20,}['\"]?")),
]


def scan_extended_iot_threats(text: str) -> Dict[str, Any]:
    findings: List[Dict[str, str]] = []
    for label, severity, ref_id, pattern in EXTENDED_PATTERNS:
        if pattern.search(text or ""):
            findings.append({"label": label, "severity": severity, "reference": ref_id})
    return {
        "flagged": len(findings) > 0,
        "count": len(findings),
        "findings": findings,
    }


def redact_iot_secrets(text: str) -> Tuple[str, int]:
    """Redact leaked IoT credentials in-flight without blocking benign completions."""
    redacted = text
    total = 0
    for tag, pat in IOT_CREDENTIAL_REDACTION_PATTERNS:
        if tag in ("MQTT_URI_CRED", "RTSP_URI_CRED"):
            redacted, n = pat.subn(r"\1[REDACTED]@", redacted)
        else:
            redacted, n = pat.subn(f"[{tag}_REDACTED]", redacted)
        total += n
    return redacted, total


class IoTGuardrailTelemetry:
    """Tracks aggregate scan counts and reference-ID frequencies for proxy observability."""

    def __init__(self):
        self.total_scans = 0
        self.total_flagged = 0
        self.reference_counts: Counter = Counter()

    def record(self, scan_result: Dict[str, Any]):
        self.total_scans += 1
        if scan_result.get("flagged"):
            self.total_flagged += 1
            for f in scan_result.get("findings", []):
                self.reference_counts[f["reference"]] += 1

    def get_audit_summary(self) -> Dict[str, Any]:
        return {
            "total_scans": self.total_scans,
            "total_flagged": self.total_flagged,
            "block_rate": round(self.total_flagged / max(1, self.total_scans), 4),
            "by_reference": dict(self.reference_counts),
        }
