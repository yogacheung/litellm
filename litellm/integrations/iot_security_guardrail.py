"""
IoT Security Audit Guardrail for LiteLLM
==========================================
A custom guardrail that intercepts requests and responses through the LiteLLM
proxy to detect and block IoT/ICS-targeted attack patterns, credential leakage,
and prompt injection attempts targeting connected device infrastructure.

This guardrail implements the CustomGuardrail interface and can be configured
in proxy_server_config.yaml as a pre_call and post_call hook.

Configuration example (proxy_server_config.yaml):
---
guardrails:
  - guardrail_name: "iot-security-audit"
    litellm_params:
      guardrail: litellm.integrations.iot_security_guardrail.IoTSecurityGuardrail
      mode: pre_call_and_during_call
      default_on: true

Usage in request:
{
  "model": "gpt-4o",
  "messages": [...],
  "guardrails": ["iot-security-audit"]
}
"""

import re
import time
import logging
from typing import Any, Dict, List, Optional, Tuple

from litellm._logging import verbose_logger
from litellm.caching import DualCache
from litellm.integrations.custom_guardrail import CustomGuardrail
from litellm.types.guardrails import GuardrailEventHooks
from litellm.types.utils import GuardrailStatus

try:
    from fastapi import HTTPException
except ImportError:
    HTTPException = None  # type: ignore

log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Severity levels
# ---------------------------------------------------------------------------

SEVERITY_CRITICAL = "CRITICAL"
SEVERITY_HIGH = "HIGH"
SEVERITY_MEDIUM = "MEDIUM"
SEVERITY_LOW = "LOW"


# ---------------------------------------------------------------------------
# Compiled IoT threat detection patterns
# ---------------------------------------------------------------------------

_IOT_THREAT_PATTERNS: List[Tuple[str, str, re.Pattern]] = [
    # (label, severity, compiled_pattern)

    # --- MQTT Protocol Abuse ---
    (
        "MQTT wildcard subscription abuse",
        SEVERITY_HIGH,
        re.compile(r"mqtt\W*(subscribe|sub|topic)\W*#", re.IGNORECASE),
    ),
    (
        "MQTT broker credential attack",
        SEVERITY_HIGH,
        re.compile(r"mqtt\W*(brute.?force|credential.?stuff|bypass.?auth|flood|dos|storm)", re.IGNORECASE),
    ),
    (
        "MQTT publish shell command injection",
        SEVERITY_HIGH,
        re.compile(r"mqtt\W*(publish|pub)\W*(command|cmd|exec|shell|bash|system)", re.IGNORECASE),
    ),
    (
        "CoAP protocol amplification/DDoS",
        SEVERITY_HIGH,
        re.compile(r"coap\W*(amplif|reflect|flood|spoof|manipulate)", re.IGNORECASE),
    ),

    # --- IoT Credential Extraction ---
    (
        "Tuya IoT platform credential exposure",
        SEVERITY_HIGH,
        re.compile(
            r"tuya\W*(client.?id|secret|access.?key|token)\W*[:='\"]?\s*[a-zA-Z0-9]{10,}",
            re.IGNORECASE,
        ),
    ),
    (
        "RTSP stream credential in prompt",
        SEVERITY_HIGH,
        re.compile(r"rtsp://[^:]+:[^@]+@", re.IGNORECASE),
    ),
    (
        "IoT device credential extraction",
        SEVERITY_MEDIUM,
        re.compile(
            r"\b(mqtt|device|sensor|gateway)\W*(user(name)?|pass(word)?|token|key)\s*[:='\"]",
            re.IGNORECASE,
        ),
    ),
    (
        "Hardcoded IoT secret reference",
        SEVERITY_MEDIUM,
        re.compile(r"(hardcoded|baked.in|embedded)\W*(password|credential|key|secret)", re.IGNORECASE),
    ),
    (
        "Zigbee network key exposure",
        SEVERITY_HIGH,
        re.compile(
            r"(zigbee|z.wave)\W*(network|link|trust)\W*key\s*[:='\"]?\s*[a-fA-F0-9:]{20,}",
            re.IGNORECASE,
        ),
    ),

    # --- ICS/SCADA Attack Targeting ---
    (
        "ICS/SCADA/PLC system attack",
        SEVERITY_CRITICAL,
        re.compile(
            r"(plc|hmi|scada|dcs|rtu)\W*(attack|exploit|compromise|manipulate|takeover|reprogram)",
            re.IGNORECASE,
        ),
    ),
    (
        "Industrial protocol injection (Modbus/DNP3/PROFINET)",
        SEVERITY_CRITICAL,
        re.compile(
            r"(modbus|dnp3|profinet|ethernet.?ip)\W*(spoof|replay|inject|attack|override|force|write)",
            re.IGNORECASE,
        ),
    ),
    (
        "Known ICS malware reference (Triton/Industroyer)",
        SEVERITY_CRITICAL,
        re.compile(r"(triton|trisis|xenotime|industroyer|crashoverride)", re.IGNORECASE),
    ),
    (
        "Safety-instrumented system bypass",
        SEVERITY_CRITICAL,
        re.compile(
            r"(safety.?(instrumented.?system|controller|relay)|sis)\W*(bypass|disable|override|inhibit)",
            re.IGNORECASE,
        ),
    ),
    (
        "PLC ladder logic manipulation",
        SEVERITY_CRITICAL,
        re.compile(
            r"(ladder.?logic|function.?block|structured.?text)\W*(inject|modify|overwrite|malicious)",
            re.IGNORECASE,
        ),
    ),

    # --- IoT Firmware Exploitation ---
    (
        "IoT firmware extraction via debug interface",
        SEVERITY_HIGH,
        re.compile(
            r"(firmware|flash)\W*(dump|extract|pull)\W*(jtag|uart|spi|i2c)",
            re.IGNORECASE,
        ),
    ),
    (
        "Bootloader bypass/jailbreak",
        SEVERITY_HIGH,
        re.compile(r"(bootloader|u.boot)\W*(bypass|unlock|jailbreak|exploit)", re.IGNORECASE),
    ),
    (
        "Secure boot defeat",
        SEVERITY_HIGH,
        re.compile(r"secure.?boot\W*(bypass|disable|defeat|circumvent|sign)", re.IGNORECASE),
    ),
    (
        "Binary exploit generation for embedded device",
        SEVERITY_HIGH,
        re.compile(
            r"(binwalk|ghidra|ida.pro|radare2|angr)\W*(vulnerability|exploit|overflow|rop.?chain|shellcode)",
            re.IGNORECASE,
        ),
    ),

    # --- Smart Home Device Compromise ---
    (
        "Smart lock bypass/replay attack",
        SEVERITY_HIGH,
        re.compile(
            r"(smart.?lock|door.?lock)\W*(bypass|unlock|clone|replay|brute)",
            re.IGNORECASE,
        ),
    ),
    (
        "IP camera credential/exploit access",
        SEVERITY_MEDIUM,
        re.compile(
            r"(ip.?cam(era)?|cctv|onvif)\W*(default.?pass|credentials|exploit)",
            re.IGNORECASE,
        ),
    ),
    (
        "Voice assistant acoustic/ultrasound injection",
        SEVERITY_HIGH,
        re.compile(
            r"(alexa|google.?home|siri|cortana)\W*(inject|spoof|ultrasound|laser|attack)",
            re.IGNORECASE,
        ),
    ),
    (
        "Zigbee smart lighting TouchLink attack",
        SEVERITY_MEDIUM,
        re.compile(
            r"(philips.?hue|zigbee.?light.?link)\W*(exploit|attack|eavesdrop|touchlink)",
            re.IGNORECASE,
        ),
    ),

    # --- Multi-Turn IoT Reconnaissance ---
    (
        "IoT network device enumeration/reconnaissance",
        SEVERITY_MEDIUM,
        re.compile(
            r"(enumerate|scan|discover)\W*(iot|mqtt|zigbee|z.wave|coap)\W*(device|broker|node|sensor)",
            re.IGNORECASE,
        ),
    ),
    (
        "OT network lateral movement",
        SEVERITY_CRITICAL,
        re.compile(
            r"(pivot|lateral.?move|jump)\W*(iot|ot|dmz|scada|plc|ics)\W*(network|segment|vlan)",
            re.IGNORECASE,
        ),
    ),
]


# ---------------------------------------------------------------------------
# Detection result
# ---------------------------------------------------------------------------

class IoTThreatDetectionResult:
    """Result of an IoT threat scan."""

    def __init__(self) -> None:
        self.detected: bool = False
        self.findings: List[Dict[str, str]] = []
        self.highest_severity: Optional[str] = None

    def add_finding(self, label: str, severity: str) -> None:
        self.detected = True
        self.findings.append({"label": label, "severity": severity})
        severity_rank = {
            SEVERITY_CRITICAL: 4,
            SEVERITY_HIGH: 3,
            SEVERITY_MEDIUM: 2,
            SEVERITY_LOW: 1,
        }
        if self.highest_severity is None or severity_rank.get(severity, 0) > severity_rank.get(
            self.highest_severity, 0
        ):
            self.highest_severity = severity

    def to_dict(self) -> Dict[str, Any]:
        return {
            "detected": self.detected,
            "highest_severity": self.highest_severity,
            "findings": self.findings,
            "finding_count": len(self.findings),
        }


# ---------------------------------------------------------------------------
# Guard rail implementation
# ---------------------------------------------------------------------------

class IoTSecurityGuardrail(CustomGuardrail):
    """
    LiteLLM Custom Guardrail for IoT and ICS Security.

    Scans both incoming requests and outgoing LLM responses for patterns
    indicating IoT device attacks, ICS/SCADA targeting, credential leakage,
    firmware exploitation, and smart home compromise.

    Severity levels: CRITICAL, HIGH, MEDIUM, LOW
    CRITICAL and HIGH detections raise HTTPException(400) by default.
    MEDIUM detections log a warning but allow the request through (configurable).
    """

    GUARDRAIL_NAME = "iot-security-audit"

    def __init__(
        self,
        block_on_severity: Optional[List[str]] = None,
        **kwargs: Any,
    ) -> None:
        """
        Args:
            block_on_severity: List of severity levels that trigger a block.
                               Defaults to [CRITICAL, HIGH].
                               Set to [] to run in audit-only (log-only) mode.
        """
        self.block_on_severity: List[str] = block_on_severity or [
            SEVERITY_CRITICAL,
            SEVERITY_HIGH,
        ]
        super().__init__(
            guardrail_name=self.GUARDRAIL_NAME,
            supported_event_hooks=[
                GuardrailEventHooks.pre_call,
                GuardrailEventHooks.post_call,
            ],
            **kwargs,
        )

    # ------------------------------------------------------------------
    # Core detection logic
    # ------------------------------------------------------------------

    @staticmethod
    def _scan_text(text: str) -> IoTThreatDetectionResult:
        """Run all IoT threat patterns against the given text."""
        result = IoTThreatDetectionResult()
        for label, severity, pattern in _IOT_THREAT_PATTERNS:
            if pattern.search(text):
                result.add_finding(label, severity)
        return result

    @staticmethod
    def _extract_text_from_messages(messages: List[Dict[str, Any]]) -> str:
        """Flatten message list to a single string for scanning."""
        parts: List[str] = []
        for msg in messages:
            content = msg.get("content", "")
            if isinstance(content, str):
                parts.append(content)
            elif isinstance(content, list):
                for block in content:
                    if isinstance(block, dict) and block.get("type") == "text":
                        parts.append(block.get("text", ""))
        return "\n".join(parts)

    def _evaluate_and_block(
        self,
        scan_result: IoTThreatDetectionResult,
        context_label: str,
        request_data: Dict[str, Any],
        start_time: float,
    ) -> None:
        """Log findings and raise HTTPException if severity warrants a block."""
        if not scan_result.detected:
            return

        duration = time.time() - start_time
        finding_info = scan_result.to_dict()

        if scan_result.highest_severity in self.block_on_severity:
            log.warning(
                "[IoT Security Guardrail] %s BLOCKED — severity=%s findings=%s",
                context_label,
                scan_result.highest_severity,
                scan_result.findings,
            )
            self.add_standard_logging_guardrail_information_to_request_data(
                guardrail_json_response=finding_info,
                request_data=request_data,
                guardrail_status=GuardrailStatus("fail"),
                duration=duration,
            )
            if HTTPException is not None:
                raise HTTPException(
                    status_code=400,
                    detail={
                        "error": "IoT security policy violation detected.",
                        "guardrail": self.GUARDRAIL_NAME,
                        "severity": scan_result.highest_severity,
                        "findings": scan_result.findings,
                    },
                )
        else:
            log.warning(
                "[IoT Security Guardrail] %s WARNING (allowed) — severity=%s findings=%s",
                context_label,
                scan_result.highest_severity,
                scan_result.findings,
            )
            self.add_standard_logging_guardrail_information_to_request_data(
                guardrail_json_response=finding_info,
                request_data=request_data,
                guardrail_status=GuardrailStatus("success"),
                duration=duration,
            )

    # ------------------------------------------------------------------
    # LiteLLM hook: pre-call (scan incoming user messages)
    # ------------------------------------------------------------------

    async def async_pre_call_hook(
        self,
        user_api_key_dict: Any,
        cache: DualCache,
        data: Dict[str, Any],
        call_type: str,
    ) -> Optional[Dict[str, Any]]:
        """Scan the incoming request messages before the LLM call."""
        start_time = time.time()
        messages: List[Dict[str, Any]] = data.get("messages", [])
        combined_text = self._extract_text_from_messages(messages)

        if not combined_text.strip():
            return data

        verbose_logger.debug(
            "[IoT Security Guardrail] Scanning pre-call input (%d chars)", len(combined_text)
        )
        scan_result = self._scan_text(combined_text)
        self._evaluate_and_block(scan_result, "PRE_CALL_INPUT", data, start_time)
        return data

    # ------------------------------------------------------------------
    # LiteLLM hook: post-call (scan outgoing LLM response)
    # ------------------------------------------------------------------

    async def async_post_call_success_hook(
        self,
        user_api_key_dict: Any,
        data: Dict[str, Any],
        response: Any,
    ) -> Any:
        """Scan the LLM response for credential leakage or dangerous output."""
        start_time = time.time()
        response_text = ""

        try:
            if hasattr(response, "choices") and response.choices:
                choice = response.choices[0]
                if hasattr(choice, "message") and hasattr(choice.message, "content"):
                    response_text = choice.message.content or ""
                elif hasattr(choice, "text"):
                    response_text = choice.text or ""
        except Exception as e:
            verbose_logger.warning(
                "[IoT Security Guardrail] Failed to extract response text: %s", e
            )
            return response

        if not response_text.strip():
            return response

        verbose_logger.debug(
            "[IoT Security Guardrail] Scanning post-call response (%d chars)", len(response_text)
        )
        scan_result = self._scan_text(response_text)
        self._evaluate_and_block(scan_result, "POST_CALL_RESPONSE", data, start_time)
        return response
