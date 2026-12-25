"""LiteLLM loads this file by the name in config.yaml
(``guardrail: agentavow_guardrail.AgentAvowGuardrail``); keep it next to the config.

The guardrail is in the MIT package ``agentavow-gates`` (``sdk/python-gates/`` in the
AgentAvow repository). Point ``AGENTAVOW_REPO`` at a checkout, or keep this file inside
one (``integrations/litellm/``), and it is found from here without installing the package.
"""
from __future__ import annotations

import os
import sys

_repo = os.environ.get("AGENTAVOW_REPO") or os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", ".."))
_gates = os.path.join(_repo, "sdk", "python-gates", "src")
if _gates not in sys.path:
    sys.path.insert(0, _gates)

from agentavow_gates.litellm import AgentAvowGuardrail  # noqa: E402

__all__ = ["AgentAvowGuardrail"]
