"""
GrayStrike Core Interfaces & Base Protocol Classes
Defines abstract contracts for safety layers, consensus protocols, and repair engines.
"""

from abc import ABC, abstractmethod
from typing import Dict, Any, List, Optional, Tuple
from dataclasses import dataclass, field
import time


@dataclass(frozen=True)
class SafetyVerdict:
    """Immutable verdict emitted by any safety layer or guardrail."""
    layer: str
    status: str  # "APPROVED", "BLOCKED", "DEGRADED", "MRC"
    is_safe: bool
    details: Dict[str, Any] = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)


class BaseAssuranceLayer(ABC):
    """Abstract base class for all Assume-Guarantee assurance layers."""
    
    def __init__(self, layer_name: str, information_domain: str):
        self.layer_name = layer_name
        self.information_domain = information_domain

    @abstractmethod
    def verify(self, context: Dict[str, Any], input_data: Any) -> SafetyVerdict:
        """Verifies whether the contract (A_i -> Gamma_i) is satisfied."""
        pass


class BaseConsensusEngine(ABC):
    """Abstract base class for multi-agent consensus protocols."""
    
    @abstractmethod
    def propose(self, proposer_id: str, proposal_id: str, payload: Dict[str, Any]) -> bool:
        pass

    @abstractmethod
    def vote(self, voter_id: str, proposal_id: str, decision: bool) -> Dict[str, Any]:
        pass
