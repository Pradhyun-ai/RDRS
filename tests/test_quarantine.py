import hashlib

import app.core.quarantine as quarantine


def test_calculate_file_hash(tmp_path):
    test_file = tmp_path / "sample.txt"
    content = b"RDRS quarantine test"

    test_file.write_bytes(content)

    expected_hash = hashlib.sha256(content).hexdigest()

    assert quarantine.calculate_file_hash(test_file) == expected_hash


def test_calculate_file_hash_large_file(tmp_path):
    test_file = tmp_path / "large.bin"
    content = b"A" * 150000

    test_file.write_bytes(content)

    expected_hash = hashlib.sha256(content).hexdigest()

    assert quarantine.calculate_file_hash(test_file) == expected_hash


def test_quarantine_file_success(tmp_path, monkeypatch):
    sandbox = tmp_path / "sandbox"
    quarantine_dir = tmp_path / "quarantine"

    sandbox.mkdir()

    source = sandbox / "sample.txt"
    content = b"Safe RDRS test evidence"
    source.write_bytes(content)

    monkeypatch.setattr(quarantine, "SANDBOX_DIR", sandbox.resolve())
    monkeypatch.setattr(quarantine, "QUARANTINE_DIR", quarantine_dir)

    result = quarantine.quarantine_file(source)

    assert result is not None
    assert result["status"] == "quarantined"
    assert result["original_path"] == str(source.resolve())
    assert result["sha256"] == hashlib.sha256(content).hexdigest()

    copied_file = quarantine_dir / result["quarantine_path"].split("/")[-1]

    assert copied_file.exists()
    assert copied_file.read_bytes() == content

    # Original file must remain unchanged.
    assert source.exists()
    assert source.read_bytes() == content


def test_quarantine_blocks_file_outside_sandbox(tmp_path, monkeypatch):
    sandbox = tmp_path / "sandbox"
    quarantine_dir = tmp_path / "quarantine"

    sandbox.mkdir()

    outside_file = tmp_path / "outside.txt"
    outside_file.write_text("Do not quarantine")

    monkeypatch.setattr(quarantine, "SANDBOX_DIR", sandbox.resolve())
    monkeypatch.setattr(quarantine, "QUARANTINE_DIR", quarantine_dir)

    result = quarantine.quarantine_file(outside_file)

    assert result is None
    assert outside_file.exists()
    assert not quarantine_dir.exists()


def test_quarantine_skips_missing_file(tmp_path, monkeypatch):
    sandbox = tmp_path / "sandbox"
    quarantine_dir = tmp_path / "quarantine"

    sandbox.mkdir()

    missing_file = sandbox / "missing.txt"

    monkeypatch.setattr(quarantine, "SANDBOX_DIR", sandbox.resolve())
    monkeypatch.setattr(quarantine, "QUARANTINE_DIR", quarantine_dir)

    result = quarantine.quarantine_file(missing_file)

    assert result is None
    assert not quarantine_dir.exists()


def test_quarantine_removes_copy_when_hash_verification_fails(
    tmp_path, monkeypatch
):
    sandbox = tmp_path / "sandbox"
    quarantine_dir = tmp_path / "quarantine"

    sandbox.mkdir()

    source = sandbox / "sample.txt"
    source.write_text("Safe test content")

    monkeypatch.setattr(quarantine, "SANDBOX_DIR", sandbox.resolve())
    monkeypatch.setattr(quarantine, "QUARANTINE_DIR", quarantine_dir)

    real_hash_function = quarantine.calculate_file_hash
    call_count = 0

    def fake_hash(file_path):
        nonlocal call_count
        call_count += 1

        if call_count == 2:
            return "incorrect-hash"

        return real_hash_function(file_path)

    monkeypatch.setattr(quarantine, "calculate_file_hash", fake_hash)

    result = quarantine.quarantine_file(source)

    assert result is None
    assert source.exists()
    assert list(quarantine_dir.iterdir()) == []


def test_quarantine_handles_copy_error(tmp_path, monkeypatch):
    sandbox = tmp_path / "sandbox"
    quarantine_dir = tmp_path / "quarantine"

    sandbox.mkdir()

    source = sandbox / "sample.txt"
    source.write_text("Safe test content")

    monkeypatch.setattr(quarantine, "SANDBOX_DIR", sandbox.resolve())
    monkeypatch.setattr(quarantine, "QUARANTINE_DIR", quarantine_dir)

    def raise_copy_error(source, destination):
        raise OSError("Simulated copy failure")

    monkeypatch.setattr(quarantine.shutil, "copy2", raise_copy_error)

    result = quarantine.quarantine_file(source)

    assert result is None
    assert source.exists()
