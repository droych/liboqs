#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Image Encryption using Classic McEliece + Key-Dependent 2D Cellular Automaton
- Loads a hardcoded image (edit the IMAGE_PATH variable)
- Encrypts with post‑quantum KEM (McEliece) + CA mask
- Decrypts and verifies
- Saves original, encrypted, decrypted images and a statistics figure
"""

import numpy as np
import hashlib
import os
import re
import matplotlib
matplotlib.use('Agg')   # No GUI, saves to files
import matplotlib.pyplot as plt
from PIL import Image
import oqs



# ============================================================
# HARDCODE YOUR IMAGE PATH HERE (Windows or Linux style)
# ============================================================
IMAGE_PATH = "C:/Users/NITS/Desktop/optcrypquan/chopper.png"
# If you are on WSL, the script will auto-convert to /mnt/c/... 
# You can also directly use Linux path, e.g.:
# IMAGE_PATH = "/mnt/c/Users/NITS/Desktop/optcrypquan/chopper.png"

# ============================================================
# Helper: convert Windows path to WSL path if needed
# ============================================================
def convert_to_wsl_path(path: str) -> str:
    """Convert a Windows-style path (C:\... or C:/...) to WSL /mnt/c/..."""
    # Check if it looks like a Windows absolute path (drive letter followed by colon)
    match = re.match(r'^([a-zA-Z]):[/\\](.*)$', path)
    if match:
        drive = match.group(1).lower()
        rest = match.group(2).replace('\\', '/')
        return f"/mnt/{drive}/{rest}"
    return path

# ============================================================
# PART 1: KEY-DEPENDENT 2D CA (unchanged)
# ============================================================
class KeyDependent2DCA:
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
        def get(x, y):
            return grid[x % rows, y % cols]
        return (get(i-1, j) + get(i+1, j) + get(i, j-1) + get(i, j+1) +
                get(i-1, j-1) + get(i-1, j+1) + get(i+1, j-1) + get(i+1, j+1))

    def _apply_rule(self, grid: np.ndarray, i: int, j: int, key_bit: int) -> int:
        rows, cols = grid.shape
        def get(x, y):
            return grid[x % rows, y % cols]
        S = self._get_neighbor_sum(grid, i, j)
        if (S + key_bit) % 2 == 0:
            return (get(i, j+1) ^ get(i, j+2) ^ get(i, j-1) ^ get(i, j-2) ^
                    get(i+1, j) ^ get(i-1, j))
        else:
            return (get(i-1, j-1) ^ get(i-1, j+1) ^ get(i+1, j-1) ^
                    get(i+1, j+1) ^ get(i+2, j+2))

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
            if verbose and (step+1) % 10 == 0:
                print(f"        CA step: {step+1}/{steps}")
        return s_curr

# ============================================================
# PART 2: McEliece KEM WRAPPER (using liboqs)
# ============================================================
class RealMcEliece:
    def __init__(self, variant: str = 'Classic-McEliece-348864'):
        self.variant = variant

    def generate_keys(self):
        with oqs.KeyEncapsulation(self.variant) as kem:
            public_key = kem.generate_keypair()
            secret_key = kem.export_secret_key()
        return public_key, secret_key

    def encrypt_session_key(self, public_key: bytes):
        with oqs.KeyEncapsulation(self.variant) as kem:
            ciphertext, shared_secret = kem.encap_secret(public_key)
        return ciphertext, shared_secret

    def decrypt_session_key(self, ciphertext: bytes, secret_key: bytes):
        with oqs.KeyEncapsulation(self.variant, secret_key=secret_key) as kem:
            shared_secret = kem.decap_secret(ciphertext)
        return shared_secret

# ============================================================
# PART 3: HYBRID IMAGE ENCRYPTOR
# ============================================================
class HybridImageEncryptor:
    def __init__(self, mceliece_variant: str = 'Classic-McEliece-348864'):
        self.mceliece = RealMcEliece(mceliece_variant)

    def _expand_secret(self, secret: bytes, length: int) -> bytes:
        result = bytearray()
        counter = 0
        while len(result) < length:
            h = hashlib.sha256(secret + counter.to_bytes(4, 'big')).digest()
            result.extend(h)
            counter += 1
        return bytes(result[:length])

    def _hash_to_seed(self, seed_small: bytes, target_cells: int) -> np.ndarray:
        result_bits = []
        counter = 0
        while len(result_bits) < target_cells:
            h = hashlib.sha256(seed_small + counter.to_bytes(4, 'big')).digest()
            for byte in h:
                for bit in range(8):
                    result_bits.append((byte >> bit) & 1)
                    if len(result_bits) >= target_cells:
                        break
                if len(result_bits) >= target_cells:
                    break
            counter += 1
        return np.array(result_bits[:target_cells])

    def encrypt_image(self, image_binary: np.ndarray, public_key: bytes, verbose=True):
        rows, cols = image_binary.shape
        total_cells = rows * cols

        ca_key = os.urandom(32)
        seed_prev_small = os.urandom(32)
        seed_curr_small = os.urandom(32)

        if verbose:
            print(f"    Image size: {rows}×{cols}")
            print(f"    CA key: {len(ca_key)} bytes")

        seed_prev = self._hash_to_seed(seed_prev_small, total_cells).reshape(rows, cols)
        seed_curr = self._hash_to_seed(seed_curr_small, total_cells).reshape(rows, cols)

        if verbose:
            print("    Generating CA mask...")
        ca = KeyDependent2DCA(ca_key)
        mask = ca.evolve_second_order(seed_prev, seed_curr, steps=20, verbose=verbose)

        encrypted = (image_binary ^ mask) % 2

        if verbose:
            print("    McEliece encryption...")
        mceliece_ct, kem_ss = self.mceliece.encrypt_session_key(public_key)

        ca_data = seed_prev_small + seed_curr_small + ca_key
        expanded_ss = self._expand_secret(kem_ss, len(ca_data))
        encrypted_ca = bytes(x ^ y for x, y in zip(ca_data, expanded_ss))

        if verbose:
            print(f"    McEliece CT: {len(mceliece_ct)} bytes")
            print(f"    Encrypted CA data: {len(encrypted_ca)} bytes")

        return encrypted, mceliece_ct, encrypted_ca

    def decrypt_image(self, encrypted_image, mceliece_ct, encrypted_ca, secret_key, verbose=True):
        rows, cols = encrypted_image.shape

        if verbose:
            print("    McEliece decryption...")
        kem_ss = self.mceliece.decrypt_session_key(mceliece_ct, secret_key)

        expanded_ss = self._expand_secret(kem_ss, len(encrypted_ca))
        ca_data = bytes(x ^ y for x, y in zip(encrypted_ca, expanded_ss))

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

    def generate_keys(self):
        return self.mceliece.generate_keys()

# ============================================================
# PART 4: IMAGE LOADING, STATISTICS, AND SAVING
# ============================================================
def load_image_as_binary(image_path: str, target_size: tuple = None, threshold: int = 128):
    img = Image.open(image_path).convert('L')
    if target_size is not None:
        img = img.resize(target_size, Image.Resampling.LANCZOS)
    arr = np.array(img, dtype=np.uint8)
    binary = (arr > threshold).astype(np.uint8)
    return binary

def create_test_image(size: int = 128) -> np.ndarray:
    img = np.zeros((size, size), dtype=np.uint8)
    quarter = size // 4
    img[quarter:3*quarter, quarter:3*quarter] = 1
    return img

def calculate_entropy(binary_img: np.ndarray) -> float:
    p1 = np.sum(binary_img) / binary_img.size
    p0 = 1 - p1
    if p0 == 0 or p1 == 0:
        return 0.0
    return -p0 * np.log2(p0) - p1 * np.log2(p1)

def save_images_and_plot(original, encrypted, decrypted, output_dir="."):
    """Save individual images and a combined figure."""
    Image.fromarray((original * 255).astype(np.uint8)).save(os.path.join(output_dir, "original.png"))
    Image.fromarray((encrypted * 255).astype(np.uint8)).save(os.path.join(output_dir, "encrypted.png"))
    Image.fromarray((decrypted * 255).astype(np.uint8)).save(os.path.join(output_dir, "decrypted.png"))
    print(f"    Saved original.png, encrypted.png, decrypted.png")

    fig = plt.figure(figsize=(14, 10))
    ax1 = fig.add_subplot(2, 2, 1)
    ax1.imshow(original, cmap='gray', vmin=0, vmax=1)
    ax1.set_title(f"Original\nEntropy: {calculate_entropy(original):.4f}\nOnes: {np.sum(original)}/{original.size}")
    ax1.axis('off')

    ax2 = fig.add_subplot(2, 2, 2)
    ax2.imshow(encrypted, cmap='gray', vmin=0, vmax=1)
    enc_entropy = calculate_entropy(encrypted)
    enc_ratio = np.sum(encrypted) / encrypted.size
    ax2.set_title(f"Encrypted\nEntropy: {enc_entropy:.4f}\nOnes ratio: {enc_ratio:.4f}")
    ax2.axis('off')

    ax3 = fig.add_subplot(2, 2, 3)
    ax3.imshow(decrypted, cmap='gray', vmin=0, vmax=1)
    ax3.set_title("Decrypted (should match original)")
    ax3.axis('off')

    ax4 = fig.add_subplot(2, 2, 4)
    ax4.hist(encrypted.flatten(), bins=2, align='left', rwidth=0.8, color='skyblue', edgecolor='black')
    ax4.set_xticks([0, 1])
    ax4.set_ylabel('Frequency')
    ax4.set_title('Encrypted Bit Distribution')
    ones = np.sum(encrypted)
    zeros = encrypted.size - ones
    expected = encrypted.size / 2
    chi2 = ((ones - expected)**2 + (zeros - expected)**2) / expected
    ax4.text(0.5, 0.9, f'χ² = {chi2:.4f}\n(ideal < 3.84)', transform=ax4.transAxes,
             ha='center', va='top', bbox=dict(boxstyle='round', facecolor='white', alpha=0.8))

    plt.tight_layout()
    fig_path = os.path.join(output_dir, "encryption_results.png")
    plt.savefig(fig_path, dpi=150, bbox_inches='tight')
    plt.close(fig)
    print(f"    Saved figure: {fig_path}")
entropy_values = []
avalanche_diffs = []      # store diff percentages (if multiple runs)
bit_distribution = None   # will store (ones, zeros) from final test

def test_correctness_with_graph(verbose=False):
    print("\n--- Test 1: Correctness ---")
    encryptor = HybridImageEncryptor()
    pub, sec = encryptor.generate_keys()
    img = create_test_image(64)
    enc, ct, enc_ca = encryptor.encrypt_image(img, pub, verbose=verbose)
    dec = encryptor.decrypt_image(enc, ct, enc_ca, sec, verbose=verbose)
    assert np.array_equal(img, dec)
    print("✓ Correctness OK – decrypted image matches original")
    return True

def test_entropy_with_graph(repetitions=20):
    print("\n--- Test 2: Entropy of Encrypted Images ---")
    encryptor = HybridImageEncryptor()
    pub, _ = encryptor.generate_keys()
    entropies = []
    for i in range(repetitions):
        img = create_test_image(64)
        enc, _, _ = encryptor.encrypt_image(img, pub, verbose=False)
        ent = calculate_entropy(enc)
        entropies.append(ent)
    avg_ent = np.mean(entropies)
    min_ent = np.min(entropies)
    print(f"  Entropy over {repetitions} runs: avg = {avg_ent:.4f}, min = {min_ent:.4f}")
    assert avg_ent > 0.99
    print("✓ Entropy OK – ciphertext is highly random")
    
    # Store for plotting
    global entropy_values
    entropy_values = entropies
    return entropies

def test_avalanche_with_graph(repetitions=10):
    print("\n--- Test 3: Avalanche Effect (flip one bit of CA key) ---")
    encryptor = HybridImageEncryptor()
    pub, _ = encryptor.generate_keys()
    img = create_test_image(64)
    
    original_ca_key = os.urandom(32)
    original_seed_prev = os.urandom(32)
    original_seed_curr = os.urandom(32)
    
    from unittest.mock import patch
    
    def encrypt_with_ca_key(ca_key):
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
            return os.urandom(size)   # fallback
        with patch('os.urandom', fixed_urandom):
            enc, _, _ = encryptor.encrypt_image(img, pub, verbose=False)
            return enc
    
    enc1 = encrypt_with_ca_key(original_ca_key)
    modified_key = bytearray(original_ca_key)
    modified_key[0] ^= 0x01
    enc2 = encrypt_with_ca_key(bytes(modified_key))
    
    total_bits = enc1.size
    diff_bits = np.sum(enc1 != enc2)
    diff_percent = (diff_bits / total_bits) * 100
    print(f"  Avalanche: {diff_bits} differing bits out of {total_bits} ({diff_percent:.2f}%)")
    assert 45 <= diff_percent <= 55
    print("✓ Avalanche OK – ciphertext changes by ~50% when CA key changes by 1 bit")
    
    global avalanche_diffs
    avalanche_diffs.append(diff_percent)
    return diff_percent

def test_statistical_distribution_with_graph(repetitions=200):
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
    expected = total / 2
    chi2 = ((ones - expected)**2 + (zeros - expected)**2) / expected
    print(f"  Chi-square statistic: {chi2:.4f}")
    if chi2 < 3.84:
        print("  ✓ Distribution is uniform (p > 0.05)")
    else:
        print("  ⚠ Distribution deviates from uniform (p < 0.05)")
    assert 0.48 < ratio_ones < 0.52, "Bit ratio should be near 0.5"
    
    global bit_distribution
    bit_distribution = (ones, zeros, total, chi2)
    return ones, zeros, chi2

def save_test_graphs():
    """Generate and save all graphs from the collected data."""
    print("\n--- Saving graphs ---")
    plt.switch_backend('Agg')   # Ensure no GUI popup
    
    # 1. Entropy histogram
    if entropy_values:
        plt.figure(figsize=(8, 5))
        plt.hist(entropy_values, bins=15, color='skyblue', edgecolor='black', alpha=0.7)
        plt.axvline(np.mean(entropy_values), color='red', linestyle='dashed', linewidth=2, label=f'Mean = {np.mean(entropy_values):.4f}')
        plt.xlabel('Entropy (bits)')
        plt.ylabel('Frequency')
        plt.title('Distribution of Encrypted Image Entropy')
        plt.legend()
        plt.grid(True, alpha=0.3)
        plt.savefig('entropy_distribution.png', dpi=150, bbox_inches='tight')
        plt.close()
        print("  Saved entropy_distribution.png")
    
    # 2. Avalanche effect (single bar, could be multiple if repetitions>1)
    if avalanche_diffs:
        plt.figure(figsize=(6, 5))
        plt.bar(['Avalanche difference'], avalanche_diffs, color='orange', edgecolor='black')
        plt.axhline(50, color='green', linestyle='--', label='Ideal 50%')
        plt.ylabel('Bit difference (%)')
        plt.title('Avalanche Effect – Single bit flip in CA key')
        plt.legend()
        plt.ylim(0, 100)
        for i, val in enumerate(avalanche_diffs):
            plt.text(i, val + 1, f'{val:.2f}%', ha='center')
        plt.savefig('avalanche_result.png', dpi=150, bbox_inches='tight')
        plt.close()
        print("  Saved avalanche_result.png")
    
    # 3. Bit distribution (pie chart and bar chart)
    if bit_distribution:
        ones, zeros, total, chi2 = bit_distribution
        # Pie chart
        plt.figure(figsize=(12, 5))
        plt.subplot(1, 2, 1)
        plt.pie([ones, zeros], labels=['Ones', 'Zeros'], autopct='%1.2f%%', colors=['#66b3ff', '#ff9999'], startangle=90)
        plt.title(f'Bit Distribution (total {total:,} bits)')
        # Bar chart
        plt.subplot(1, 2, 2)
        plt.bar(['Ones', 'Zeros'], [ones, zeros], color=['#66b3ff', '#ff9999'], edgecolor='black')
        plt.axhline(total/2, color='green', linestyle='--', label='Expected 50%')
        plt.ylabel('Count')
        plt.title(f'Chi-square = {chi2:.4f} (p > 0.05)')
        plt.legend()
        plt.tight_layout()
        plt.savefig('bit_distribution.png', dpi=150, bbox_inches='tight')
        plt.close()
        print("  Saved bit_distribution.png")
    
    print("All graphs saved.")

def run_all_tests_with_graphs():
    print("=" * 70)
    print("RUNNING FULL TEST SUITE (with graph saving)")
    print("=" * 70)
    
    # Run tests and collect data
    test_correctness_with_graph(verbose=False)
    test_entropy_with_graph(repetitions=20)
    test_avalanche_with_graph(repetitions=1)
    test_statistical_distribution_with_graph(repetitions=200)
    
    # Save graphs
    save_test_graphs()
    
    print("\n" + "=" * 70)
    print("ALL TESTS PASSED ✓")
    print("Graphs saved as:")
    print("  - entropy_distribution.png")
    print("  - avalanche_result.png")
    print("  - bit_distribution.png")
    print("=" * 70)

# ============================================================
# MAIN – HARDCODED IMAGE PATH
# ============================================================
if __name__ == "__main__":
    print("=" * 70)
    print("IMAGE ENCRYPTION USING McELIECE + KEY-DEPENDENT 2D CA")
    print("=" * 70)

    # Convert the hardcoded path (if Windows style) to WSL path
    image_path = convert_to_wsl_path(IMAGE_PATH)
    print(f"Using image path: {image_path}")

    if not os.path.exists(image_path):
        print(f"File not found: {image_path}")
        print("Using built‑in test image instead.")
        original = create_test_image(128)
        print(f"Test image size: {original.shape}")
    else:
        print("Loading image and converting to binary...")
        # Resize to 256x256 for speed (change to None to keep original size)
        original = load_image_as_binary(image_path, target_size=(256, 256), threshold=128)
        print(f"Image size: {original.shape}")

    print("\n[1] Generating McEliece keys (this may take ~10 seconds)...")
    encryptor = HybridImageEncryptor(mceliece_variant='Classic-McEliece-348864')
    public_key, secret_key = encryptor.generate_keys()
    print(f"    Public key size: {len(public_key):,} bytes")
    print(f"    Secret key size: {len(secret_key):,} bytes")

    print("\n[2] Encrypting image...")
    encrypted, mceliece_ct, encrypted_ca = encryptor.encrypt_image(original, public_key, verbose=True)

    print("\n[3] Decrypting image...")
    decrypted = encryptor.decrypt_image(encrypted, mceliece_ct, encrypted_ca, secret_key, verbose=True)

    print("\n[4] Verification:")
    is_valid = np.array_equal(original, decrypted)
    print(f"    Original == Decrypted? {is_valid}")
    if is_valid:
        print("    ✓ SUCCESS! Perfect encryption/decryption.")
    else:
        diff = np.sum(original != decrypted)
        print(f"    ✗ Differences: {diff} pixels (should be 0)")

    print("\n[5] Saving images and statistics...")
    save_images_and_plot(original, encrypted, decrypted, output_dir=".")

    print("\n" + "=" * 70)
    print("DONE. Files saved:")
    print("  - original.png")
    print("  - encrypted.png")
    print("  - decrypted.png")
    print("  - encryption_results.png")
    print("=" * 70)
    run_all_tests_with_graphs()