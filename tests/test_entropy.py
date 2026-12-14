import os
from app.core.entropy import (
    calculate_entropy,
    calculate_file_entropy
)

def test_empty_data():
    assert calculate_entropy(b"") == 0.0

def test_repeated_data():
    entropy = calculate_entropy(b"AAAAAAAAAA")
    assert entropy == 0.0

def test_random_data():
    random_data = os.urandom(100000)
    entropy = calculate_entropy(random_data)
    assert entropy > 7.5

def test_file_entropy(tmp_path):
    test_file = tmp_path / "normal.txt"
    test_file.write_text("Hello RDRS " * 100)
    entropy = calculate_file_entropy(str(test_file))
    assert 0 <= entropy <= 8