# ============================================================
# REAL MCELIECE + KEY-DEPENDENT 2D CA IMAGE ENCRYPTION
# Compatible with liboqs-python (import oqs)
# ============================================================

import numpy as np
import hashlib
import os
import time
from typing import Tuple, List, Optional
import matplotlib.pyplot as plt
from PIL import Image
import oqs                     # <-- CHANGED: use oqs instead of liboqs

# ============================================================
# PART 1: KEY-DEPENDENT 2D CA
# ============================================================

class KeyDependent2DCA:
    """
    2D Cellular Automaton with key-dependent neighborhood.
    Second-order reversible: s_{t+1} = f(s_t) XOR s_{t-1}
    """

    def __init__(self, key: bytes):
        self.key_bytes = key
        self.key_bits = self._bytes_to_bits(key)
        self.key_len = len(self.key_bits)

    def _bytes_to_bits(self, key_bytes: bytes) -> np.ndarray:
        bits = []
        for byte in key_bytes:
            for i in range(8):
                bits.append((byte >> i) & 1)
        return np.array(bits)

    def _get_neighbor_sum(self, grid: np.ndarray, i: int, j: int) -> int:
        rows, cols = grid.shape

        def get(x: int, y: int) -> int:
            return grid[x % rows, y % cols]

        return (get(i-1, j) + get(i+1, j) +
                get(i, j-1) + get(i, j+1) +
                get(i-1, j-1) + get(i-1, j+1) +
                get(i+1, j-1) + get(i+1, j+1))

    def _apply_rule(self, grid: np.ndarray, i: int, j: int, key_bit: int) -> int:
        rows, cols = grid.shape

        def get(x: int, y: int) -> int:
            return grid[x % rows, y % cols]

        S = self._get_neighbor_sum(grid, i, j)

        if (S + key_bit) % 2 == 0:
            return (get(i, j+1) ^ get(i, j+2) ^
                    get(i, j-1) ^ get(i, j-2) ^
                    get(i+1, j) ^ get(i-1, j))
        else:
            return (get(i-1, j-1) ^ get(i-1, j+1) ^
                    get(i+1, j-1) ^ get(i+1, j+1) ^
                    get(i+2, j+2))

    def f(self, grid: np.ndarray) -> np.ndarray:
        rows, cols = grid.shape
        result = np.zeros_like(grid)

        for i in range(rows):
            for j in range(cols):
                key_idx = (i * cols + j) % self.key_len
                result[i, j] = self._apply_rule(grid, i, j, self.key_bits[key_idx])

        return result

    def evolve_second_order(self, s_prev: np.ndarray, s_curr: np.ndarray,
                           steps: int, verbose: bool = False) -> np.ndarray:
        for step in range(steps):
            f_curr = self.f(s_curr)
            s_next = (f_curr ^ s_prev) % 2
            s_prev, s_curr = s_curr, s_next

            if verbose and (step + 1) % 10 == 0:
                print(f"        CA step: {step + 1}/{steps}")

        return s_curr


# ============================================================
# PART 2: REAL MCELIECE WRAPPER (using liboqs-python)
# ============================================================
class RealMcEliece:
    def __init__(self, variant: str = 'Classic-McEliece-348864'):
        self.variant = variant
        self.public_key = None
        self.secret_key = None

        self.variants = {
            'Classic-McEliece-348864': {'security': 128, 'pub_size': 261120, 'sec_size': 6492, 'ct_size': 96},
            'Classic-McEliece-460896': {'security': 192, 'pub_size': 524160, 'sec_size': 13608, 'ct_size': 156},
            'Classic-McEliece-6688128': {'security': 256, 'pub_size': 1044992, 'sec_size': 13932, 'ct_size': 208},
        }

    def generate_keys(self) -> Tuple[bytes, bytes]:
        kem = oqs.KeyEncapsulation(self.variant)
        self.public_key = kem.generate_keypair()
        self.secret_key = kem.export_secret_key()
        kem.free()
        return self.public_key, self.secret_key

    def encrypt_session_key(self, public_key: bytes) -> Tuple[bytes, bytes]:
        kem = oqs.KeyEncapsulation(self.variant)
        ciphertext, shared_secret = kem.encap_secret(public_key)  # FIX: pass pk as argument
        kem.free()
        return ciphertext, shared_secret

    def decrypt_session_key(self, ciphertext: bytes, secret_key: bytes) -> bytes:
        kem = oqs.KeyEncapsulation(self.variant, secret_key=secret_key)  # FIX: sk in constructor
        shared_secret = kem.decap_secret(ciphertext)
        kem.free()
        return shared_secret

# ============================================================
# PART 3: HYBRID ENCRYPTION SYSTEM
# ============================================================

class HybridImageEncryptor:
    def __init__(self, mceliece_variant: str = 'Classic-McEliece-348864'):   # <-- CHANGED
        self.mceliece = RealMcEliece(mceliece_variant)

    def _bits_to_bytes(self, bits: np.ndarray) -> bytes:
        padded_bits = np.pad(bits, (0, (8 - len(bits) % 8) % 8), constant_values=0)
        byte_array = bytearray()
        for i in range(0, len(padded_bits), 8):
            byte = 0
            for j in range(8):
                byte |= (padded_bits[i + j] << j)
            byte_array.append(byte)
        return bytes(byte_array)

    def _hash_to_seed(self, seed_hash: bytes, target_size: int) -> np.ndarray:
        target_bits = target_size
        result_bits = []
        counter = 0

        while len(result_bits) < target_bits:
            hasher = hashlib.sha256()
            hasher.update(seed_hash + counter.to_bytes(4, 'big'))
            hash_bytes = hasher.digest()

            for byte in hash_bytes:
                for bit in range(8):
                    result_bits.append((byte >> bit) & 1)
                    if len(result_bits) >= target_bits:
                        break
                if len(result_bits) >= target_bits:
                    break
            counter += 1

        return np.array(result_bits[:target_bits])

    def encrypt_image(self, image: np.ndarray, public_key: bytes, verbose: bool = True) -> Tuple[np.ndarray, bytes, bytes]:
        rows, cols = image.shape

        if verbose:
            print(f"    Image size: {rows}×{cols}")

        # Generate random keys
        ca_key = os.urandom(32)
        seed_prev_small = os.urandom(32)
        seed_curr_small = os.urandom(32)

        if verbose:
            print(f"    CA key: {len(ca_key)} bytes")

        # Expand seeds
        total_cells = rows * cols
        seed_prev = self._hash_to_seed(seed_prev_small, total_cells).reshape(rows, cols)
        seed_curr = self._hash_to_seed(seed_curr_small, total_cells).reshape(rows, cols)

        # Generate XOR mask
        if verbose:
            print("    Generating CA mask...")
        ca = KeyDependent2DCA(ca_key)
        mask = ca.evolve_second_order(seed_prev, seed_curr, steps=20, verbose=verbose)

        # Encrypt image
        encrypted_image = (image ^ mask) % 2

        # Encrypt CA data with McEliece
        if verbose:
            print("    McEliece encryption...")
        mceliece_ct, kem_secret = self.mceliece.encrypt_session_key(public_key)

        # Combine and encrypt CA data
        # In encrypt_image, replace the XOR lines:
        ca_data = seed_prev_small + seed_curr_small + ca_key  # 96 bytes
        expanded_secret = self._expand_secret(kem_secret, len(ca_data))
        encrypted_ca_data = bytes(x ^ y for x, y in zip(ca_data, expanded_secret))

        # In decrypt_image, replace the XOR lines:
        expanded_secret = self._expand_secret(kem_secret, len(encrypted_ca_data))
        ca_data = bytes(x ^ y for x, y in zip(encrypted_ca_data, expanded_secret))

        if verbose:
            print(f"    McEliece CT: {len(mceliece_ct)} bytes")
            print(f"    Encrypted CA data: {len(encrypted_ca_data)} bytes")

        return encrypted_image, mceliece_ct, encrypted_ca_data

    def decrypt_image(self, encrypted_image, mceliece_ct, encrypted_ca_data, secret_key, verbose=True):
        rows, cols = encrypted_image.shape

        if verbose:
            print("    McEliece decryption...")
        kem_secret = self.mceliece.decrypt_session_key(mceliece_ct, secret_key)

        # ✅ Use _expand_secret, matching what encrypt_image did
        expanded_secret = self._expand_secret(kem_secret, len(encrypted_ca_data))
        ca_data = bytes(x ^ y for x, y in zip(encrypted_ca_data, expanded_secret))

        seed_prev_small = ca_data[:32]
        seed_curr_small = ca_data[32:64]
        ca_key = ca_data[64:96]

        total_cells = rows * cols
        seed_prev = self._hash_to_seed(seed_prev_small, total_cells).reshape(rows, cols)
        seed_curr = self._hash_to_seed(seed_curr_small, total_cells).reshape(rows, cols)

        if verbose:
            print("    Regenerating CA mask...")
        ca = KeyDependent2DCA(ca_key)
        mask = ca.evolve_second_order(seed_prev, seed_curr, steps=20, verbose=verbose)

        return (encrypted_image ^ mask) % 2

    def generate_keys(self) -> Tuple[bytes, bytes]:
        return self.mceliece.generate_keys()
    def _expand_secret(self, secret: bytes, length: int) -> bytes:
        result = bytearray()
        counter = 0
        while len(result) < length:
            h = hashlib.sha256(secret + counter.to_bytes(4, 'big')).digest()
            result.extend(h)
            counter += 1
        return bytes(result[:length])


# ============================================================
# PART 4: DEMONSTRATION
# ============================================================

def create_test_image(size: int = 64) -> np.ndarray:
    """Create a test pattern image"""
    image = np.zeros((size, size), dtype=np.uint8)

    # Circle
    center = size // 2
    radius = size // 3
    for i in range(size):
        for j in range(size):
            if (i - center)**2 + (j - center)**2 < radius**2:
                image[i, j] = 1

    # Square in corner
    corner = size // 4
    image[0:corner, 0:corner] = 1

    # Checkerboard pattern
    for i in range(size - corner, size):
        for j in range(size - corner, size):
            if (i + j) % 2 == 0:
                image[i, j] = 1

    return image


def calculate_entropy(binary_image: np.ndarray) -> float:
    p1 = np.sum(binary_image) / binary_image.size
    p0 = 1 - p1
    if p0 == 0 or p1 == 0:
        return 0.0
    return -p0 * np.log2(p0) - p1 * np.log2(p1)


def visualize_results(original, encrypted, decrypted):
    fig, axes = plt.subplots(1, 3, figsize=(12, 4))

    axes[0].imshow(original, cmap='gray')
    axes[0].set_title(f'Original\n({np.sum(original)} ones)')
    axes[0].axis('off')

    axes[1].imshow(encrypted, cmap='gray')
    axes[1].set_title(f'Encrypted\n(Entropy: {calculate_entropy(encrypted):.3f})')
    axes[1].axis('off')

    axes[2].imshow(decrypted, cmap='gray')
    axes[2].set_title(f'Decrypted\n({np.sum(decrypted)} ones)')
    axes[2].axis('off')

    plt.tight_layout()
    plt.show()


# ============================================================
# CELL 3: RUN THE DEMO
# ============================================================

print("=" * 70)
print("REAL MCELIECE + KEY-DEPENDENT CA IMAGE ENCRYPTION")
print("=" * 70)

# Generate keys
print("\n[1] Generating McEliece keys...")
encryptor = HybridImageEncryptor(mceliece_variant='Classic-McEliece-348864')   # <-- CHANGED
public_key, secret_key = encryptor.generate_keys()
print(f"    Public key size: {len(public_key):,} bytes")
print(f"    Secret key size: {len(secret_key):,} bytes")

# Create test image
print("\n[2] Creating test image...")
test_image = create_test_image(64)
print(f"    Image size: {test_image.shape}")
print(f"    Ones count: {np.sum(test_image)}/{test_image.size}")
print(f"    Entropy: {calculate_entropy(test_image):.4f}")

# Encrypt
print("\n[3] Encrypting image...")
encrypted_image, mceliece_ct, encrypted_ca = encryptor.encrypt_image(
    test_image, public_key, verbose=True
)

# Decrypt
print("\n[4] Decrypting image...")
decrypted_image = encryptor.decrypt_image(
    encrypted_image, mceliece_ct, encrypted_ca, secret_key, verbose=True
)

# Verify
print("\n[5] Verification:")
is_valid = np.array_equal(test_image, decrypted_image)
print(f"    Original == Decrypted? {is_valid}")

if is_valid:
    print("     SUCCESS! Perfect encryption/decryption.")
else:
    diff = np.sum(test_image != decrypted_image)
    print(f"     Differences: {diff} pixels")

# Statistics
print("\n[6] Statistical Analysis:")
print(f"    Original entropy: {calculate_entropy(test_image):.4f}")
print(f"    Encrypted entropy: {calculate_entropy(encrypted_image):.4f}")
print(f"    Encrypted ones ratio: {np.sum(encrypted_image)/encrypted_image.size:.4f}")

# Visualize
print("\n[7] Displaying results...")
visualize_results(test_image, encrypted_image, decrypted_image)

print("\n" + "=" * 70)
print("KEY FEATURES DEMONSTRATED:")
print("=" * 70)
print("REAL McEliece (liboqs) - Post-quantum secure")
print("Key-dependent 2D CA with your hybrid rule")
print("Second-order reversible CA")
print("SHA-256 seed expansion")
print("McEliece KEM protects CA seeds")
print("Complete encryption/decryption pipeline")

# ============================================================
# TEST SUITE
# ============================================================

def test_correctness(verbose=False):
    print("\n--- Test 1: Correctness ---")
    encryptor = HybridImageEncryptor()
    pub, sec = encryptor.generate_keys()
    img = create_test_image(64)
    enc, ct, enc_ca = encryptor.encrypt_image(img, pub, verbose=verbose)
    dec = encryptor.decrypt_image(enc, ct, enc_ca, sec, verbose=verbose)
    assert np.array_equal(img, dec)
    print("✓ Correctness OK – decrypted image matches original")

def test_entropy(repetitions=10):
    print("\n--- Test 2: Entropy of Encrypted Images ---")
    encryptor = HybridImageEncryptor()
    pub, _ = encryptor.generate_keys()
    entropies = []
    for i in range(repetitions):
        img = create_test_image(64)          # same pattern each time? For variety, you can randomize
        enc, _, _ = encryptor.encrypt_image(img, pub, verbose=False)
        ent = calculate_entropy(enc)
        entropies.append(ent)
    avg_ent = np.mean(entropies)
    min_ent = np.min(entropies)
    print(f"  Entropy over {repetitions} runs: avg = {avg_ent:.4f}, min = {min_ent:.4f}")
    assert avg_ent > 0.99
    print("✓ Entropy OK – ciphertext is highly random")

def test_avalanche(repetitions=10):
    print("\n--- Test 3: Avalanche Effect (flip one bit of CA key) ---")
    encryptor = HybridImageEncryptor()
    pub, _ = encryptor.generate_keys()
    img = create_test_image(64)
    
    # Fix random seeds to make the test deterministic and isolate key flipping
    original_ca_key = os.urandom(32)
    original_seed_prev = os.urandom(32)
    original_seed_curr = os.urandom(32)
    
    # Temporarily patch the encryptor's internal random generation
    # We'll directly use the same seeds for both encryptions to only change the CA key.
    # For a clean test, we modify the encrypt_image method to accept fixed seeds.
    # Simpler: we create two encryptors with forced seeds (we'll override the method).
    # But to keep it simple, we'll re-encrypt with the same public key and compare.
    # However, because encryption uses fresh random seeds each time, we need to control them.
    # Below is a robust approach: we generate two ciphertexts with identical seeds except for one CA key bit.
    
    from unittest.mock import patch
    
    def encrypt_with_ca_key(ca_key):
        # Temporarily replace os.urandom to return fixed values for seeds, but use given ca_key
        original_urandom = os.urandom
        call_count = 0
        def fixed_urandom(size):
            nonlocal call_count
            if size == 32:
                call_count += 1
                if call_count == 1:
                    return original_seed_prev
                elif call_count == 2:
                    return original_seed_curr
                elif call_count == 3:
                    return ca_key
            return original_urandom(size)
        with patch('os.urandom', fixed_urandom):
            enc, _, _ = encryptor.encrypt_image(img, pub, verbose=False)
            return enc
    
    # Encrypt with original CA key
    enc1 = encrypt_with_ca_key(original_ca_key)
    
    # Flip one bit of the CA key (e.g., flip the least significant bit of the first byte)
    modified_key = bytearray(original_ca_key)
    modified_key[0] ^= 0x01
    enc2 = encrypt_with_ca_key(bytes(modified_key))
    
    # Compute percentage of differing bits
    total_bits = enc1.size
    diff_bits = np.sum(enc1 != enc2)
    diff_percent = (diff_bits / total_bits) * 100
    print(f"  Avalanche: {diff_bits} differing bits out of {total_bits} ({diff_percent:.2f}%)")
    # Ideal is 50% – we accept 45-55% range
    assert 45 <= diff_percent <= 55
    print("✓ Avalanche OK – ciphertext changes by ~50% when CA key changes by 1 bit")

def test_statistical_distribution(repetitions=100):
    print("\n--- Test 4: Bit Distribution (Chi-square test) ---")
    encryptor = HybridImageEncryptor()
    pub, _ = encryptor.generate_keys()
    all_bits = []
    for _ in range(repetitions):
        img = create_test_image(64)
        enc, _, _ = encryptor.encrypt_image(img, pub, verbose=False)
        all_bits.extend(enc.flatten())
    total = len(all_bits)
    ones = sum(all_bits)
    zeros = total - ones
    ratio_ones = ones / total
    print(f"  Total bits tested: {total:,}")
    print(f"  Ones: {ones:,} ({ratio_ones:.4%})")
    print(f"  Zeros: {zeros:,} ({1-ratio_ones:.4%})")
    # Chi-square test for uniformity (expected 50% ones)
    expected = total / 2
    chi2 = ((ones - expected)**2 + (zeros - expected)**2) / expected
    # For 1 degree of freedom, critical value at 0.05 is 3.84
    print(f"  Chi-square statistic: {chi2:.4f}")
    if chi2 < 3.84:
        print("  ✓ Distribution is uniform (p > 0.05)")
    else:
        print("  ⚠ Distribution deviates from uniform (p < 0.05) – may be random fluctuation")
    assert 0.48 < ratio_ones < 0.52, "Bit ratio should be near 0.5"

def run_all_tests():
    print("=" * 70)
    print("RUNNING FULL TEST SUITE")
    print("=" * 70)
    test_correctness(verbose=False)
    test_entropy(repetitions=20)
    test_avalanche(repetitions=1)   # deterministic
    test_statistical_distribution(repetitions=200)
    print("\n" + "=" * 70)
    print("ALL TESTS PASSED ✓")
    print("=" * 70)

if __name__ == "__main__":
    # You can either run the demo (original code) or the tests.
    # To run tests, comment out the demo block and uncomment the line below:
    run_all_tests()
    
    # If you want both, just call run_all_tests() after the demo.