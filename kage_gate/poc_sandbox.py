"""
Ring 4 Sandbox Proof-by-Execution Runner (Ephemeral Docker Container).

Security Hardening Flags (Mandatory):
  docker run --rm --network=none --read-only --pids-limit=64 --memory=256m ...
Fail-Closed Policy:
  NEVER executes untrusted `poc_pytest` snippets directly on the host OS.
  When Docker is unavailable on the host, returns `UNVERIFIED_DOCKER_UNAVAILABLE`
  while preserving the exact hardened Docker CLI invocation for inspection/CI.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List

DEFAULT_SANDBOX_IMAGE = "logos-poc-sandbox:latest"


def build_sandbox_docker_command(
    *,
    workdir: str,
    image: str = DEFAULT_SANDBOX_IMAGE,
) -> List[str]:
    """Construct exact ephemeral read-only network-disabled Docker command array."""
    return [
        "docker",
        "run",
        "--rm",
        "--network=none",
        "--read-only",
        "--pids-limit=64",
        "--memory=256m",
        "--cpus=0.5",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=32m",
        "-e",
        "PYTHONDONTWRITEBYTECODE=1",
        "-v",
        f"{workdir}:/sandbox:ro",
        "-w",
        "/sandbox",
        image,
        "pytest",
        "-q",
        "-p",
        "no:cacheprovider",
        "--tb=short",
        "/sandbox/test_poc.py",
    ]


def run_poc_in_sandbox(
    *,
    target_filename: str,
    target_source: str,
    poc_pytest: str,
    image: str = DEFAULT_SANDBOX_IMAGE,
    timeout_sec: int = 15,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """
    Execute an LLM-generated `poc_pytest` inside a strictly isolated ephemeral Docker sandbox.
    Never executes untrusted code on the host.
    """
    if not poc_pytest or not poc_pytest.strip():
        return {
            "status": "UNVERIFIED",
            "executed": False,
            "reason": "EMPTY_POC_PYTEST",
            "docker_command": [],
        }

    tmp_dir = tempfile.mkdtemp(prefix="kage-poc-sandbox-")
    try:
        target_path = Path(tmp_dir) / Path(target_filename or "target.py").name
        poc_path = Path(tmp_dir) / "test_poc.py"
        target_path.write_text(target_source, encoding="utf-8")
        poc_path.write_text(poc_pytest, encoding="utf-8")
        try:
            os.chmod(tmp_dir, 0o755)
            os.chmod(target_path, 0o644)
            os.chmod(poc_path, 0o644)
        except OSError:
            pass

        cmd = build_sandbox_docker_command(workdir=tmp_dir, image=image)
        docker_bin = shutil.which("docker")
        if dry_run or not docker_bin:
            return {
                "status": "UNVERIFIED_DOCKER_UNAVAILABLE" if not docker_bin else "UNVERIFIED_DRY_RUN",
                "executed": False,
                "reason": "DOCKER_BINARY_NOT_FOUND" if not docker_bin else "DRY_RUN_MODE",
                "docker_command": cmd,
            }

        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=max(5, int(timeout_sec)),
            check=False,
        )
        # In pytest: exit code 0 means exploit assertion passed (CONFIRMED_BY_EXECUTION)
        confirmed = proc.returncode == 0
        return {
            "status": "CONFIRMED_BY_EXECUTION" if confirmed else "UNVERIFIED",
            "executed": True,
            "exit_code": proc.returncode,
            "docker_command": cmd,
            "stdout_tail": (proc.stdout or "")[-800:],
            "stderr_tail": (proc.stderr or "")[-400:],
        }
    except subprocess.TimeoutExpired:
        return {
            "status": "UNVERIFIED",
            "executed": True,
            "reason": "SANDBOX_TIMEOUT",
        }
    except Exception as exc:
        return {
            "status": "UNVERIFIED",
            "executed": False,
            "reason": f"SANDBOX_ERROR: {exc}",
        }
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
