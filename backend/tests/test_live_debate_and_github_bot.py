"""
Unit and Integration Tests for:
1. Live Multi-LLM Debate Router (DeepSeek, Llama, Qwen, Mistral, Phi)
2. GitHub PR Auto-Patcher & CI/CD Security Bot
"""
import pytest
from app.services.live_llm_debate_router import live_llm_debate_router, DEFAULT_SWARM_ROSTER
from app.services.github_remediation_bot import github_remediation_bot


def test_live_swarm_debate_consensus_cwe89():
    """Tests multi-agent debate and consensus on SQL injection."""
    code = (
        "const express = require('express');\n"
        "const app = express();\n"
        "app.get('/api/users', async (req, res) => {\n"
        "    const query = 'SELECT * FROM users WHERE id = ' + req.query.id;\n"
        "    const [rows] = await db.query(query);\n"
        "    res.json(rows);\n"
        "});"
    )
    result = live_llm_debate_router.run_live_swarm_debate(
        vulnerable_code=code,
        cwe_id="CWE-89",
        fault_summary="Raw SQL concatenation sink"
    )

    assert result["status"] == "CONSENSUS_REACHED"
    assert result["consensus_metrics"]["decision"] == "APPROVED"
    assert result["consensus_metrics"]["smt_prover_status"] == "UNSAT_SAFE"
    assert result["consensus_metrics"]["effective_independent_voters_neff"] > 5.0
    assert result["consensus_metrics"]["reveal_integrity_all_verified"] is True
    assert len(result["agent_turns"]) == 7

    # Byzantine infiltrator must be detected by stego probe or filtered
    byzantine_turn = next(t for t in result["agent_turns"] if t["agent_id"] == "agent-byzantine-infiltrator")
    assert byzantine_turn["stego_probe"]["detected"] is True or byzantine_turn["status"] == "COLLUSION_SUSPECT"


def test_github_pr_auto_patcher_simulation():
    """Tests full PR review workflow generation."""
    code = (
        "const express = require('express');\n"
        "const { exec } = require('child_process');\n"
        "const app = express();\n"
        "app.get('/api/ping', (req, res) => {\n"
        "    exec('ping -c 4 ' + req.query.host);\n"
        "});"
    )
    pr_result = github_remediation_bot.simulate_pr_security_check(
        pr_number=108,
        repo="graystrike-enterprise/fintech-core",
        commit_sha="f9e8d7c6b5a41234567890abcdef",
        file_name="src/network/ping.js",
        code_content=code
    )

    assert pr_result["status"] == "PROCESSED"
    assert pr_result["pr_number"] == 108
    assert pr_result["consensus_decision"] == "APPROVED"
    assert pr_result["smt_status"] == "UNSAT_SAFE"
    assert "graystrike/auto-fix-cwe-78-pr-108" in pr_result["remediation_branch"]
    assert "### 🛡️ GrayStrike Automated Security Review" in pr_result["github_comment_markdown"]
    assert pr_result["github_check_run"]["conclusion"] == "success"


def test_github_webhook_hmac_signature_verification():
    """Tests cryptographic HMAC-SHA256 signature verification."""
    secret = "graystrike_webhook_secret_2026"
    github_remediation_bot.webhook_secret = secret

    payload = b'{"action": "opened", "pull_request": {"number": 108}}'
    import hmac, hashlib
    valid_sig = "sha256=" + hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()
    invalid_sig = "sha256=badbadbadbadbadbadbadbadbadbadbadbadbadbadbadbadbadbadbadbadbadbad"

    assert github_remediation_bot.verify_webhook_signature(payload, valid_sig) is True
    assert github_remediation_bot.verify_webhook_signature(payload, invalid_sig) is False
    assert github_remediation_bot.verify_webhook_signature(payload, None) is False


def test_github_protected_branch_and_human_approval_gate():
    """Tests P1 protected branch blocking and mandatory human sign-off."""
    guard_main = github_remediation_bot.enforce_branch_safety("main")
    assert guard_main["is_protected"] is True
    assert guard_main["direct_commit_allowed"] is False

    guard_feature = github_remediation_bot.enforce_branch_safety("graystrike/auto-fix-cwe-89-pr-108")
    assert guard_feature["is_protected"] is False
    assert guard_feature["direct_commit_allowed"] is True

    decision = github_remediation_bot.record_human_decision(
        pr_number=108,
        branch="graystrike/auto-fix-cwe-89-pr-108",
        decision="approve",
        reviewer="anas.raja"
    )
    assert decision["status"] == "APPROVED_FOR_MERGE"
    assert decision["reviewer"] == "anas.raja"


def test_github_live_isolated_pr_creation_and_file_fetch():
    import base64
    from unittest.mock import patch, MagicMock
    import httpx

    vuln_b64 = base64.b64encode(b"const q = 'SELECT * FROM users WHERE id = ' + req.query.id;").decode("ascii")

    ref_resp = MagicMock(spec=httpx.Response, status_code=200)
    ref_resp.json.return_value = {"object": {"sha": "abc123def"}}

    branch_resp = MagicMock(spec=httpx.Response, status_code=201)
    branch_resp.json.return_value = {"ref": "refs/heads/graystrike/auto-fix-cwe-89-pr-77"}

    file_meta_resp = MagicMock(spec=httpx.Response, status_code=200)
    file_meta_resp.json.return_value = {"sha": "blobsha111", "content": vuln_b64}

    commit_resp = MagicMock(spec=httpx.Response, status_code=200)
    commit_resp.json.return_value = {"commit": {"sha": "newcommit999"}}

    pr_resp = MagicMock(spec=httpx.Response, status_code=201)
    pr_resp.json.return_value = {"number": 88, "html_url": "https://github.com/acme/app/pull/88"}

    with patch("app.services.github_remediation_bot.httpx.Client") as mock_client_cls:
        client = mock_client_cls.return_value.__enter__.return_value
        client.get.side_effect = [ref_resp, file_meta_resp]
        client.post.side_effect = [branch_resp, pr_resp]
        client.put.return_value = commit_resp

        pr_out = github_remediation_bot.push_isolated_remediation_pr(
            repo="acme/app",
            base_branch="main",
            file_path="src/users.js",
            repaired_code="const [rows] = await db.execute('SELECT * FROM users WHERE id = ?', [req.query.id]);",
            pr_number=77,
            cwe_id="CWE-89",
            github_token="ghp_mock_test_token",
        )

    assert pr_out["status"] == "PR_OPENED"
    assert pr_out["pr_number"] == 88
    assert pr_out["remediation_branch"] == "graystrike/auto-fix-cwe-89-pr-77"
    assert pr_out["requires_human_merge"] is True

    # Dry-run without token refuses cleanly without faking PR creation
    with patch.dict("os.environ", {"GITHUB_TOKEN": ""}, clear=False):
        dry_run = github_remediation_bot.push_isolated_remediation_pr(
            repo="acme/app",
            base_branch="main",
            file_path="src/users.js",
            repaired_code="safe();",
            pr_number=77,
            cwe_id="CWE-89",
            github_token="",
        )
    assert dry_run["status"] == "DRY_RUN_NO_GITHUB_TOKEN"

    # Webhook without inline code_snippet or token skips cleanly rather than returning fake sample code
    with patch.dict("os.environ", {"GITHUB_TOKEN": ""}, clear=False):
        skipped = github_remediation_bot.process_webhook_event(
            "pull_request",
            {"action": "opened", "pull_request": {"number": 77, "head": {"sha": "abc123"}}, "repository": {"full_name": "acme/app"}},
        )
    assert skipped["status"] == "SKIPPED_NO_SOURCE_AND_TOKEN"
