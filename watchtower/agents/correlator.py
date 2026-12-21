"""Correlator: confirm vulnerabilities by matching black-box and white-box findings.

Black-box testing attacks the running app from outside; white-box analysis
reads its source code. Each alone produces noise: black-box scanners raise
false positives, and SAST flags code paths that may not be reachable at
runtime. Where the two independently point at the SAME weakness, the finding is
far more likely to be a real, exploitable vulnerability.

This node runs once, after the planner decides the test is finished. It splits
the accumulated findings into black-box and white-box sets and asks the model
to match them by vulnerability class (CWE), affected endpoint/parameter, and
source location, emitting one "Confirmed (black-box + white-box)" finding per
corroborated pair. It never invents findings outside the two input sets.
"""

import logging
from typing import List, Optional

from pydantic import BaseModel, Field
from langchain_core.messages import SystemMessage, HumanMessage
from langchain_core.output_parsers import PydanticOutputParser

from watchtower.core.state import AgentState
from watchtower.agents.planner import get_llm


class Correlation(BaseModel):
    vulnerability_class: str = Field(
        description="The shared weakness, e.g. 'SQL Injection' or 'CWE-89'."
    )
    severity: str = Field(description="Critical, High, Medium, Low, or Info.")
    confidence: int = Field(
        description="1-10 confidence that this is a real, exploitable vulnerability, "
        "given that black-box and white-box evidence agree.",
        ge=1,
        le=10,
    )
    blackbox_evidence: str = Field(
        description="The black-box finding (tool output / endpoint) that supports this."
    )
    whitebox_evidence: str = Field(
        description="The white-box finding (file/line, source pattern) that supports this."
    )
    rationale: str = Field(
        description="Why the two findings describe the same underlying vulnerability."
    )


class CorrelationOutput(BaseModel):
    correlations: List[Correlation] = Field(
        description="Vulnerabilities corroborated by BOTH black-box and white-box evidence. "
        "Empty if nothing matches across the two sets."
    )


SYSTEM_PROMPT = """\
You are a security correlation engine. You are given two independent sets of \
findings for the same application:
- BLACK-BOX findings, from attacking the running app from outside.
- WHITE-BOX findings, from static analysis of its source code.

Your job is to find pairs that describe the SAME underlying vulnerability -- \
matching on weakness class (CWE), the affected endpoint or parameter, and the \
implicated source location. A match means both methods independently found it, \
so it is very likely real and exploitable: report it as confirmed with higher \
confidence.

Rules:
- Only report a correlation when there is genuine evidence on BOTH sides.
- Never invent findings that are not in the supplied sets.
- A weakness seen by only one method is NOT a correlation; leave it out.
- Output ONLY valid JSON matching the schema: no prose, no markdown fences.\
"""


def _format(findings: list) -> str:
    lines = []
    for i, f in enumerate(findings, 1):
        lines.append(
            f"[{i}] {f.get('title', 'Untitled')} "
            f"(severity: {f.get('severity', 'Unknown')}, "
            f"tools: {', '.join(f.get('source_tools', []) ) or 'unknown'})\n"
            f"    {f.get('description', '')}\n"
            f"    evidence: {f.get('evidence', '')}"
        )
    return "\n".join(lines) if lines else "(none)"


def _build_finding(c: Correlation) -> dict:
    return {
        "title": f"Confirmed: {c.vulnerability_class} (black-box + white-box)",
        "severity": c.severity,
        "analysis_type": "correlated",
        "confidence": c.confidence,
        "description": (
            f"Confirmed by cross-checking black-box and white-box evidence "
            f"(confidence {c.confidence}/10).\n\n"
            f"Why they match:\n  {c.rationale}\n\n"
            f"Black-box evidence:\n  {c.blackbox_evidence}\n\n"
            f"White-box evidence:\n  {c.whitebox_evidence}"
        ),
        "evidence": "Correlated by the black-box/white-box correlation engine.",
    }


def correlator_node(state: AgentState) -> dict:
    findings = state.get("findings", [])
    blackbox = [f for f in findings if f.get("analysis_type") == "black-box"]
    whitebox = [f for f in findings if f.get("analysis_type") == "white-box"]

    # Correlation needs evidence from both sides. With only one, there is
    # nothing to cross-check, so the run ends with the findings as they are.
    if not blackbox or not whitebox:
        return {
            "messages": [
                "Correlation skipped: need both black-box and white-box findings "
                f"(have {len(blackbox)} black-box, {len(whitebox)} white-box). "
                "Provide --source and allow a white-box tool (semgrep/bandit/njsscan) "
                "to enable cross-checking."
            ]
        }

    parser = PydanticOutputParser(pydantic_object=CorrelationOutput)
    user_prompt = (
        "Correlate these two finding sets and respond with JSON matching the schema.\n\n"
        f"--- BLACK-BOX FINDINGS ---\n{_format(blackbox)}\n\n"
        f"--- WHITE-BOX FINDINGS ---\n{_format(whitebox)}\n\n"
        f"{parser.get_format_instructions()}"
    )

    try:
        llm = get_llm()
        chain = llm | parser
        result: CorrelationOutput = chain.invoke(
            [SystemMessage(content=SYSTEM_PROMPT), HumanMessage(content=user_prompt)]
        )
        confirmed = [_build_finding(c) for c in result.correlations]
        logging.info(f"Correlation engine confirmed {len(confirmed)} vulnerability(ies).")
        return {"findings": confirmed}
    except Exception as e:
        return {"messages": [f"Correlation error: {e}"]}
