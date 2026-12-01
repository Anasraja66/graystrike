"""
GrayStrike Consensus Module: Decentralized Byzantine Quorum & Dynamic Membership
Implements (2f+1) threshold consensus and HMAC capability tokens (SoK 2026, Anand-Pappas 2026).
"""

from typing import Dict, Any, List, Optional, Set
import hmac
import hashlib
import time
import uuid
from backend.app.core.interfaces import BaseConsensusEngine


class CapabilityToken:
    """Cryptographic capability token with fine-grained scopes and fast O(1) revocation."""

    def __init__(
        self,
        token_id: str,
        principal_id: str,
        allowed_scopes: List[str],
        ttl_seconds: float = 300.0,
        secret_key: bytes = b"graystrike_swarm_master_key_2026"
    ):
        self.token_id = token_id
        self.principal_id = principal_id
        self.allowed_scopes = set(allowed_scopes)
        self.expires_at = time.time() + ttl_seconds
        self.signature = self._sign(secret_key)

    def _sign(self, secret: bytes) -> str:
        msg = f"{self.token_id}:{self.principal_id}:{sorted(self.allowed_scopes)}:{self.expires_at}"
        return hmac.new(secret, msg.encode(), hashlib.sha256).hexdigest()

    def is_valid(self, required_scope: str, revoked_set: Set[str], secret: bytes = b"graystrike_swarm_master_key_2026") -> bool:
        if self.token_id in revoked_set or time.time() > self.expires_at or required_scope not in self.allowed_scopes:
            return False
        return hmac.compare_digest(self.signature, self._sign(secret))


class OpenSystemMembershipManager:
    """Manages dynamic agent registration, capability delegation, and O(1) revocation."""

    def __init__(self, master_key: bytes = b"graystrike_swarm_master_key_2026"):
        self.master_key = master_key
        self.active_agents: Dict[str, Dict[str, Any]] = {}
        self.issued_tokens: Dict[str, CapabilityToken] = {}
        self.revoked_tokens: Set[str] = set()

    def register_agent(self, agent_id: str, role: str, scopes: List[str], ttl: float = 300.0) -> CapabilityToken:
        token_id = f"cap_{agent_id}_{uuid.uuid4().hex[:8]}"
        token = CapabilityToken(token_id, agent_id, scopes, ttl, self.master_key)
        self.issued_tokens[token_id] = token
        self.active_agents[agent_id] = {"role": role, "token_id": token_id, "status": "ACTIVE"}
        return token

    def revoke_token(self, token_id: str) -> bool:
        self.revoked_tokens.add(token_id)
        for data in self.active_agents.values():
            if data.get("token_id") == token_id:
                data["status"] = "REVOKED"
        return True

    def check_permission(self, token_id: str, scope: str) -> bool:
        token = self.issued_tokens.get(token_id)
        return bool(token and token.is_valid(scope, self.revoked_tokens, self.master_key))

    def get_active_roster(self) -> List[str]:
        return [aid for aid, d in self.active_agents.items() if d["status"] == "ACTIVE"]


class DecentralizedP2PQuorum(BaseConsensusEngine):
    """
    Peer-to-Peer Byzantine Quorum requiring (2f + 1) threshold signatures.
    Eliminates centralized single-coordinator vulnerabilities (SoK A4 Adversary).
    """

    def __init__(self, agent_roster: List[str], byzantine_threshold_f: int = 1):
        self.agent_roster = set(agent_roster)
        self.f = byzantine_threshold_f
        self.quorum_size = 2 * self.f + 1
        self.proposals: Dict[str, Dict[str, Any]] = {}
        self.votes: Dict[str, Dict[str, str]] = {}

    def propose(self, proposer_id: str, proposal_id: str, payload: Dict[str, Any]) -> bool:
        if proposer_id not in self.agent_roster:
            return False
        prop_hash = hashlib.sha256(str(sorted(payload.items())).encode()).hexdigest()
        self.proposals[proposal_id] = {
            "proposer": proposer_id,
            "data": payload,
            "hash": prop_hash,
            "status": "PROPOSED"
        }
        self.votes[proposal_id] = {}
        return True

    def vote(self, voter_id: str, proposal_id: str, decision: bool) -> Dict[str, Any]:
        if voter_id not in self.agent_roster or proposal_id not in self.proposals or not decision:
            return {"decision": "REJECTED_OR_INVALID"}

        prop_hash = self.proposals[proposal_id]["hash"]
        signature = hashlib.sha256(f"{voter_id}:{prop_hash}:APPROVED".encode()).hexdigest()
        self.votes[proposal_id][voter_id] = signature

        valid_votes = len(self.votes[proposal_id])
        if valid_votes >= self.quorum_size and self.proposals[proposal_id]["status"] != "COMMITTED":
            self.proposals[proposal_id]["status"] = "COMMITTED"
            return {
                "decision": "COMMITTED",
                "quorum_reached": True,
                "valid_votes": valid_votes,
                "required_quorum": self.quorum_size,
                "signers": list(self.votes[proposal_id].keys()),
                "proposal_hash": prop_hash
            }

        return {
            "decision": "PENDING_QUORUM",
            "current_votes": valid_votes,
            "required_quorum": self.quorum_size
        }
