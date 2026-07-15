"""
Test SandboxConfig validation and _build_code_tar (no Docker needed).
"""
import io
import tarfile

import pytest
from sandbox.docker_runner import SandboxConfig, SecureSandbox


class TestSandboxConfig:
    def test_defaults(self):
        cfg = SandboxConfig()
        assert cfg.image == "python:3.10-slim"
        assert cfg.mem_limit == "256m"
        assert cfg.timeout == 30
        assert cfg.pids_limit == 50

    def test_custom(self):
        cfg = SandboxConfig(image="python:3.11-slim", mem_limit="512m", timeout=60)
        assert cfg.image == "python:3.11-slim"
        assert cfg.mem_limit == "512m"
        assert cfg.timeout == 60

    def test_cpu_limits(self):
        cfg = SandboxConfig(cpu_quota=25000, cpu_period=100000)
        # 25000 / 100000 = 0.25 core
        assert cfg.cpu_quota == 25000


class TestBuildCodeTar:
    def test_single_file(self):
        tar_bytes = SecureSandbox._build_code_tar(
            "print('hello world')", {}
        )
        buf = io.BytesIO(tar_bytes)
        with tarfile.open(fileobj=buf, mode="r") as tar:
            members = tar.getmembers()
            assert len(members) == 1
            assert members[0].name == "poc/main.py"
            assert members[0].mode == 0o755

    def test_main_file_content(self):
        code = "import sys\nprint(sys.version)"
        tar_bytes = SecureSandbox._build_code_tar(code, {})
        buf = io.BytesIO(tar_bytes)
        with tarfile.open(fileobj=buf, mode="r") as tar:
            content = tar.extractfile("poc/main.py").read().decode()
            assert content == code

    def test_with_extra_files(self):
        tar_bytes = SecureSandbox._build_code_tar(
            "print('main')",
            {"config.ini": "[settings]\nkey=val\n"},
        )
        buf = io.BytesIO(tar_bytes)
        with tarfile.open(fileobj=buf, mode="r") as tar:
            members = tar.getmembers()
            assert len(members) == 2
            names = {m.name for m in members}
            assert "poc/main.py" in names
            assert "poc/config.ini" in names

    def test_extra_file_content(self):
        extra = "hello extra"
        tar_bytes = SecureSandbox._build_code_tar("main", {"extra.txt": extra})
        buf = io.BytesIO(tar_bytes)
        with tarfile.open(fileobj=buf, mode="r") as tar:
            content = tar.extractfile("poc/extra.txt").read().decode()
            assert content == extra
