"""AISS Intelligence Package — P1.0 Native Intelligence Core.

This package provides AISS's own internally-engineered intelligence framework.
It is NOT a wrapper around an external AI API.

Subsystems:
- core          : IntelligenceCore — central coordinator
- context       : Structured engineering context models and builder
- knowledge     : Internal knowledge graph representation
- reasoning     : Custom reasoning algorithms (Bayesian, rule-based)
- learning      : Feedback collection and evaluation infrastructure
- memory        : Intelligence-specific persistence layer
- interfaces    : Provider-independent model interface
- config        : Intelligence configuration
"""

from intelligence.core.intelligence_core import IntelligenceCore
from intelligence.config.intelligence_config import IntelligenceConfig, intelligence_config

__all__ = [
    "IntelligenceCore",
    "IntelligenceConfig",
    "intelligence_config",
]
