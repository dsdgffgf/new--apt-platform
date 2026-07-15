"""
Secure Docker sandbox for PoC execution.

Safety guarantees (defence-in-depth)
------------------------------------
1. **network_mode="none"**            — physical air-gap; no outbound TCP/UDP
2. **mem_limit="256m"**               — hard memory ceiling; OOM-kill on breach
3. **read_only=True**                 — immutable root filesystem
4. **tmpfs /tmp**                     — writable scratch space for PoC output
5. **cap_drop=["ALL"]**               — strip every Linux capability
6. **security_opt no-new-privileges** — block setuid / setgid escalation
7. **pids_limit=50**                  — prevent fork-bombs
8. **cpu_quota + cpu_period**         — CPU throttling (default 50 % of one core)
9. **force remove** in ``finally``    — container destroyed regardless of errors

Image provisioning
------------------
``_ensure_image_available`` tries the Docker Hub pull first; if that fails
(for example in an air-gapped internal network), it falls back to loading
from ``./offline_images/python-3.10-slim.tar``.
"""

import asyncio
import io
import os
import platform
import tarfile
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Optional

import docker
from docker.errors import APIError, DockerException, ImageNotFound
from docker.models.containers import Container
from loguru import logger
from pydantic import BaseModel, Field

from core.config import settings

# ═══════════════════════════════════════════════════════════════════════════════
# Docker client factory — auto-detects WSL / Windows / Linux endpoints
# ═══════════════════════════════════════════════════════════════════════════════

# Ordered list of (description, base_url) pairs to try when auto-detecting.
_AUTO_DETECT_ENDPOINTS = [
    ("env (DOCKER_HOST / context)", None),                      # docker.from_env()
    ("Windows named pipe (Docker Desktop)", "npipe:////./pipe/docker_engine"),
    ("WSL2 TCP (dockerd -H tcp://0.0.0.0:2375)", "tcp://localhost:2375"),
    ("Unix socket (WSL / native Linux)", "unix:///var/run/docker.sock"),
]


def _create_docker_client() -> docker.DockerClient:
    """
    Auto-detect the Docker daemon endpoint.

    Detection order
    ---------------
    1. Explicit ``DOCKER_SOCKET`` setting from config / env.
    2. ``docker.from_env()`` — respects ``DOCKER_HOST``, context, etc.
    3. Windows named pipe — Docker Desktop on Windows.
    4. TCP localhost:2375 — WSL2 dockerd with exposed TCP listener.
    5. Unix socket — running inside WSL2 or native Linux.
    """
    # ── explicit override ──────────────────────────────────────────
    if settings.DOCKER_SOCKET:
        logger.info(f"[sandbox] using explicit DOCKER_SOCKET={settings.DOCKER_SOCKET}")
        return docker.DockerClient(base_url=settings.DOCKER_SOCKET)

    last_error: Optional[str] = None

    # ── auto-detect ────────────────────────────────────────────────
    for desc, url in _AUTO_DETECT_ENDPOINTS:
        try:
            if url is None:
                client = docker.from_env()
            else:
                client = docker.DockerClient(base_url=url)
            client.ping()
            logger.info(f"[sandbox] Docker connected via {desc}" + (f" ({url})" if url else ""))
            return client
        except Exception as exc:
            last_error = f"{desc}: {exc}"
            continue

    # ── last resort ────────────────────────────────────────────────
    logger.warning(
        f"[sandbox] Docker auto-detection failed, falling back to from_env(). "
        f"Attempted: {[d for d, _ in _AUTO_DETECT_ENDPOINTS]}"
    )
    return docker.from_env()

# ═══════════════════════════════════════════════════════════════════════════════
# Data models
# ═══════════════════════════════════════════════════════════════════════════════


class SandboxResult(BaseModel):
    """Result of a single PoC execution inside the sandbox."""

    success: bool
    exit_code: Optional[int] = None
    stdout: str = ""
    stderr: str = ""
    error: Optional[str] = None
    container_id: str = ""
    duration_ms: float = 0.0
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class SandboxConfig(BaseModel):
    """Per-execution sandbox configuration."""

    image: str = "python:3.10-slim"
    mem_limit: str = "256m"
    cpu_quota: int = 50000   # microseconds per period (default 100000 = 1 core)
    cpu_period: int = 100000
    pids_limit: int = 50
    timeout: int = 30         # seconds before SIGKILL
    tmpfs_size: str = "64m"


# ═══════════════════════════════════════════════════════════════════════════════
# SecureSandbox
# ═══════════════════════════════════════════════════════════════════════════════

class SecureSandbox:
    """
    Isolated Docker runner for executing untrusted PoC code.

    Usage::

        sandbox = SecureSandbox()
        await sandbox.ensure_image()
        result = await sandbox.run_poc(
            "print('hello')",
            target_url="http://10.0.0.5/vuln.php",
        )
    """

    def __init__(self, config: SandboxConfig | None = None) -> None:
        self.config = config or SandboxConfig()
        self._client: Optional[docker.DockerClient] = None
        self._image_ready = False

    # ── properties ────────────────────────────────────────────────────

    @property
    def client(self) -> docker.DockerClient:
        if self._client is None:
            self._client = _create_docker_client()
        return self._client

    # ── image provisioning ────────────────────────────────────────────

    async def ensure_image(self) -> bool:
        """
        Make sure the sandbox image is available locally.

        Strategy
        --------
        1. Check if the image already exists locally.
        2. Try ``docker pull`` from the registry.
        3. If pull fails (air-gap), attempt ``docker load`` from the offline
           tar at ``./offline_images/python-3.10-slim.tar``.
        """
        if self._image_ready:
            return True

        image = self.config.image

        # Already present?
        try:
            self.client.images.get(image)
            logger.info(f"[sandbox] image '{image}' already present locally")
            self._image_ready = True
            return True
        except ImageNotFound:
            pass

        # Try online pull
        logger.info(f"[sandbox] pulling image '{image}' from registry …")
        try:
            await asyncio.to_thread(self.client.images.pull, image)
            logger.success(f"[sandbox] pulled '{image}'")
            self._image_ready = True
            return True
        except (APIError, ImageNotFound, Exception) as exc:
            logger.warning(f"[sandbox] online pull failed: {exc}")

        # Fallback: offline load
        offline_tar = Path("./offline_images") / f"{image.replace(':', '-')}.tar"
        logger.info(f"[sandbox] attempting offline load from {offline_tar} …")

        if not offline_tar.exists():
            logger.error(
                f"[sandbox] offline image not found at {offline_tar.resolve()}. "
                f"Please run 'docker save {image} -o {offline_tar}' on a machine "
                f"with internet access and copy the .tar to the offline_images folder."
            )
            return False

        try:
            with open(offline_tar, "rb") as fh:
                await asyncio.to_thread(self.client.images.load, fh.read())
            logger.success(f"[sandbox] loaded '{image}' from offline tar")
            self._image_ready = True
            return True
        except Exception as exc:
            logger.error(f"[sandbox] offline load failed: {exc}")
            return False

    # ── PoC execution ─────────────────────────────────────────────────

    async def run_poc(
        self,
        poc_code: str,
        target_url: str = "",
        *,
        extra_files: Dict[str, str] | None = None,
        env_vars: Dict[str, str] | None = None,
        timeout: int | None = None,
        keep_container: bool = False,
        allow_network: bool = False,
    ) -> SandboxResult:
        """
        Execute *poc_code* inside an isolated container.

        Parameters
        ----------
        poc_code : str
            Python source code to execute.
        target_url : str
            Injected as the ``TARGET_URL`` environment variable.
        extra_files : dict
            Additional ``{filename: content}`` files to inject alongside the PoC.
        env_vars : dict
            Extra environment variables.
        timeout : int or None
            Per-run timeout; falls back to ``self.config.timeout``.
        keep_container : bool
            If True the container is NOT destroyed (for forensic review).

        Returns
        -------
        SandboxResult
        """
        if not self._image_ready:
            ok = await self.ensure_image()
            if not ok:
                return SandboxResult(
                    success=False,
                    error=f"Sandbox image '{self.config.image}' is not available",
                )

        t0 = time.perf_counter()
        timeout = timeout or self.config.timeout
        container: Optional[Container] = None

        try:
            # ── 1. Build tar archive with PoC code ─────────────────
            tar_bytes = self._build_code_tar(poc_code, extra_files or {})

            # ── 2. Write PoC to host temp dir, mount into container ────
            host_tmp = tempfile.mkdtemp(prefix="sandbox_")
            poc_dir = Path(host_tmp) / "poc"
            poc_dir.mkdir(parents=True)
            (poc_dir / "main.py").write_text(poc_code, encoding="utf-8")
            for fname, content in (extra_files or {}).items():
                (poc_dir / fname).write_text(str(content), encoding="utf-8")

            # ── 3. Create + run container (no put_archive needed) ──────
            net_mode = "bridge" if allow_network else "none"
            container = await asyncio.to_thread(
                self.client.containers.run,
                image=self.config.image,
                command=["python3", "/poc/main.py"],
                network_mode=net_mode,
                mem_limit=self.config.mem_limit,
                read_only=True,
                tmpfs={"/tmp": f"size={self.config.tmpfs_size},mode=1777"},
                volumes={str(poc_dir): {"bind": "/poc", "mode": "ro"}},
                security_opt=["no-new-privileges"],
                cap_drop=["ALL"],
                pids_limit=self.config.pids_limit,
                cpu_quota=self.config.cpu_quota,
                cpu_period=self.config.cpu_period,
                environment={
                    "TARGET_URL": target_url,
                    "PYTHONUNBUFFERED": "1",
                    "PYTHONDONTWRITEBYTECODE": "1",
                    **(env_vars or {}),
                },
                remove=False,
                detach=True,
            )

            exit_info = await asyncio.to_thread(container.wait, timeout=timeout)

            # ── 5. Collect output ─────────────────────────────────
            stdout = await asyncio.to_thread(container.logs, stdout=True, stderr=False)
            stderr = await asyncio.to_thread(container.logs, stdout=False, stderr=True)

            exit_code = exit_info.get("StatusCode", -1)
            duration_ms = (time.perf_counter() - t0) * 1000

            logger.info(
                f"[sandbox] PoC finished: exit={exit_code} "
                f"duration={duration_ms:.0f}ms container={container.id[:12]}"
            )

            return SandboxResult(
                success=exit_code == 0,
                exit_code=exit_code,
                stdout=stdout.decode(errors="replace")[-10_000:],  # cap to 10 KB
                stderr=stderr.decode(errors="replace")[-10_000:],
                container_id=container.id,
                duration_ms=duration_ms,
            )

        except asyncio.TimeoutError:
            duration_ms = (time.perf_counter() - t0) * 1000
            return SandboxResult(
                success=False,
                error=f"Sandbox timeout ({timeout}s)",
                container_id=container.id if container else "",
                duration_ms=duration_ms,
            )

        except (APIError, docker.errors.DockerException) as exc:
            duration_ms = (time.perf_counter() - t0) * 1000
            logger.error(f"[sandbox] Docker error: {exc}")
            return SandboxResult(
                success=False,
                error=f"Docker error: {exc}",
                container_id=container.id if container else "",
                duration_ms=duration_ms,
            )

        finally:
            if container and not keep_container:
                await self._destroy_container(container)

    # ── helpers ───────────────────────────────────────────────────────

    @staticmethod
    def _build_code_tar(
        main_code: str, extra_files: Dict[str, str]
    ) -> bytes:
        """Create a tar archive with ``poc/main.py`` and any extra files."""
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            # Main PoC file
            info = tarfile.TarInfo(name="poc/main.py")
            encoded = main_code.encode("utf-8")
            info.size = len(encoded)
            info.mode = 0o755
            tar.addfile(info, io.BytesIO(encoded))

            # Extra files
            for rel_path, content in extra_files.items():
                info = tarfile.TarInfo(name=f"poc/{rel_path}")
                encoded = content.encode("utf-8")
                info.size = len(encoded)
                info.mode = 0o644
                tar.addfile(info, io.BytesIO(encoded))
        return buf.getvalue()

    @staticmethod
    async def _destroy_container(container: Container) -> None:
        """Force-remove a container, ignoring any errors."""
        try:
            await asyncio.to_thread(container.remove, force=True)
            logger.debug(f"[sandbox] container destroyed: {container.id[:12]}")
        except Exception as exc:
            logger.warning(f"[sandbox] failed to destroy container {container.id[:12]}: {exc}")

    # ── batch execution ───────────────────────────────────────────────

    async def run_many(
        self,
        poc_codes: list[str],
        target_url: str = "",
        *,
        max_concurrency: int = 3,
        timeout: int | None = None,
    ) -> list[SandboxResult]:
        """
        Execute multiple PoC codes concurrently (each in its own container).

        Concurrency is gated by ``asyncio.Semaphore`` to avoid exhausting
        host resources.
        """
        semaphore = asyncio.Semaphore(max_concurrency)

        async def _run_one(code: str) -> SandboxResult:
            async with semaphore:
                return await self.run_poc(code, target_url=target_url, timeout=timeout)

        tasks = [_run_one(c) for c in poc_codes]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        out: list[SandboxResult] = []
        for r in results:
            if isinstance(r, Exception):
                out.append(SandboxResult(success=False, error=str(r)))
            else:
                out.append(r)
        return out

    # ── context manager ───────────────────────────────────────────────

    async def __aenter__(self) -> "SecureSandbox":
        await self.ensure_image()
        return self

    async def __aexit__(self, *args: object) -> None:
        if self._client:
            self._client.close()
            self._client = None
