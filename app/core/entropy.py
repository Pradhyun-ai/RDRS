import math
from collections import Counter

def calculate_entropy(data: bytes) -> float:
    """
    Calculate Shannon entropy of byte data.

    Returns a value between 0 and 8.
    """

    if not data:
        return 0.0

    total_bytes = len(data)

    # Count frequency of each byte
    byte_counts = Counter(data)

    entropy = 0.0

    # Calculate Shannon entropy
    for count in byte_counts.values():

        probability = count / total_bytes

        entropy -= probability * math.log2(probability)

    return entropy


def calculate_file_entropy(file_path: str) -> float:
    """
    Read the first 64 KB of a file
    and calculate its entropy.
    """

    with open(file_path, "rb") as file:
        data = file.read(65536)

    return calculate_entropy(data)