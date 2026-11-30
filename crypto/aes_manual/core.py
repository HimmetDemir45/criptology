"""Kütüphanesiz AES-128 blok şifresi (FIPS-197) — Yunus Özkan.

Bu dosya tek bir 16 byte'lık bloğu şifreler / çözer. Çalışma modu (CBC) ve
dolgu (PKCS#7) crypto/aes_manual/__init__.py içindedir.

Durum (state) 4x4 byte'lık bir matristir. FIPS-197'deki gibi sütun sütun
doldurulur: state[r][c] = blok[r + 4c]. Kodda düz bir 16 elemanlı liste
kullanıyoruz; indeks = r + 4*c.

Şifreleme (10 tur):
    AddRoundKey(0)
    1..9. turlar: SubBytes, ShiftRows, MixColumns, AddRoundKey
    10. tur:      SubBytes, ShiftRows, AddRoundKey   (MixColumns yok)
Çözme bu adımların tersini ters sırada uygular.
"""

from __future__ import annotations

NB = 4   # Durumdaki sütun sayısı
NK = 4   # Anahtardaki 32 bitlik kelime sayısı (128 bit)
NR = 10  # Tur sayısı


# ---------------------------------------------------------------------------
# GF(2^8) aritmetiği
# ---------------------------------------------------------------------------
# AES'te byte'lar GF(2^8) cisminin elemanlarıdır. Toplama XOR'dur, çarpma
# x^8 + x^4 + x^3 + x + 1 (0x11B) indirgeme polinomuna göre yapılır.

def xtime(a: int) -> int:
    """a'yı x ile (yani 2 ile) çarpar."""
    a <<= 1
    if a & 0x100:
        a ^= 0x11B
    return a & 0xFF


def gf_mul(a: int, b: int) -> int:
    """GF(2^8)'de a * b ("Rus köylüsü" yöntemi: kaydır ve XOR'la)."""
    result = 0
    while b:
        if b & 1:
            result ^= a
        a = xtime(a)
        b >>= 1
    return result


def _gf_inverse(a: int) -> int:
    """Çarpmaya göre ters: a^254 = a^-1 (0'ın tersi 0 kabul edilir)."""
    if a == 0:
        return 0
    result, power, exp = 1, a, 254
    while exp:
        if exp & 1:
            result = gf_mul(result, power)
        power = gf_mul(power, power)
        exp >>= 1
    return result


# ---------------------------------------------------------------------------
# S-box ve ters S-box
# ---------------------------------------------------------------------------
# Tablo elle yazılmak yerine tanımından hesaplanır:
#   S(a) = Affine(a^-1),  b_i = b_i ^ b_(i+4) ^ b_(i+5) ^ b_(i+6) ^ b_(i+7) ^ c_i,  c = 0x63
# Doğruluğu testlerde FIPS-197'deki bilinen değerlerle kontrol edilir.

def _rotl8(x: int, shift: int) -> int:
    return ((x << shift) | (x >> (8 - shift))) & 0xFF


def _build_sbox() -> tuple[list[int], list[int]]:
    sbox = [0] * 256
    inv_sbox = [0] * 256
    for a in range(256):
        b = _gf_inverse(a)
        s = b ^ _rotl8(b, 1) ^ _rotl8(b, 2) ^ _rotl8(b, 3) ^ _rotl8(b, 4) ^ 0x63
        sbox[a] = s
        inv_sbox[s] = a
    return sbox, inv_sbox


SBOX, INV_SBOX = _build_sbox()

# Anahtar genişletmede kullanılan tur sabitleri: 01, 02, 04, ..., 1B, 36
RCON = [0x01]
for _ in range(NR - 1):
    RCON.append(xtime(RCON[-1]))


# ---------------------------------------------------------------------------
# Tur dönüşümleri (state: 16 elemanlı liste, sütun öncelikli)
# ---------------------------------------------------------------------------

def sub_bytes(state: list[int]) -> None:
    for i in range(16):
        state[i] = SBOX[state[i]]


def inv_sub_bytes(state: list[int]) -> None:
    for i in range(16):
        state[i] = INV_SBOX[state[i]]


def shift_rows(state: list[int]) -> None:
    """r. satır r byte sola döndürülür."""
    for r in range(1, 4):
        row = [state[r + 4 * c] for c in range(NB)]
        row = row[r:] + row[:r]
        for c in range(NB):
            state[r + 4 * c] = row[c]


def inv_shift_rows(state: list[int]) -> None:
    """r. satır r byte sağa döndürülür."""
    for r in range(1, 4):
        row = [state[r + 4 * c] for c in range(NB)]
        row = row[-r:] + row[:-r]
        for c in range(NB):
            state[r + 4 * c] = row[c]


def mix_columns(state: list[int]) -> None:
    """Her sütun sabit matrisle çarpılır:
        [02 03 01 01]
        [01 02 03 01]
        [01 01 02 03]
        [03 01 01 02]
    """
    for c in range(NB):
        a0, a1, a2, a3 = state[4 * c: 4 * c + 4]
        state[4 * c + 0] = xtime(a0) ^ (xtime(a1) ^ a1) ^ a2 ^ a3
        state[4 * c + 1] = a0 ^ xtime(a1) ^ (xtime(a2) ^ a2) ^ a3
        state[4 * c + 2] = a0 ^ a1 ^ xtime(a2) ^ (xtime(a3) ^ a3)
        state[4 * c + 3] = (xtime(a0) ^ a0) ^ a1 ^ a2 ^ xtime(a3)


def inv_mix_columns(state: list[int]) -> None:
    """Ters matris:
        [0E 0B 0D 09]
        [09 0E 0B 0D]
        [0D 09 0E 0B]
        [0B 0D 09 0E]
    """
    for c in range(NB):
        a0, a1, a2, a3 = state[4 * c: 4 * c + 4]
        state[4 * c + 0] = gf_mul(a0, 0x0E) ^ gf_mul(a1, 0x0B) ^ gf_mul(a2, 0x0D) ^ gf_mul(a3, 0x09)
        state[4 * c + 1] = gf_mul(a0, 0x09) ^ gf_mul(a1, 0x0E) ^ gf_mul(a2, 0x0B) ^ gf_mul(a3, 0x0D)
        state[4 * c + 2] = gf_mul(a0, 0x0D) ^ gf_mul(a1, 0x09) ^ gf_mul(a2, 0x0E) ^ gf_mul(a3, 0x0B)
        state[4 * c + 3] = gf_mul(a0, 0x0B) ^ gf_mul(a1, 0x0D) ^ gf_mul(a2, 0x09) ^ gf_mul(a3, 0x0E)


def add_round_key(state: list[int], round_key: list[int]) -> None:
    for i in range(16):
        state[i] ^= round_key[i]


# ---------------------------------------------------------------------------
# Anahtar genişletme
# ---------------------------------------------------------------------------

def expand_key(key: bytes) -> list[list[int]]:
    """16 byte'lık anahtardan 11 tur anahtarı (her biri 16 byte) üretir.

    w[i] 4 byte'lık kelimedir. İlk 4 kelime anahtarın kendisidir; sonrakiler:
        w[i] = w[i-4] ^ temp
        temp = SubWord(RotWord(w[i-1])) ^ Rcon   (i 4'ün katıysa)
        temp = w[i-1]                            (değilse)
    """
    if len(key) != 4 * NK:
        raise ValueError(f"AES-128 anahtarı 16 byte olmalı, {len(key)} byte verildi")

    words = [list(key[4 * i: 4 * i + 4]) for i in range(NK)]
    for i in range(NK, NB * (NR + 1)):
        temp = list(words[i - 1])
        if i % NK == 0:
            temp = temp[1:] + temp[:1]                 # RotWord
            temp = [SBOX[b] for b in temp]             # SubWord
            temp[0] ^= RCON[i // NK - 1]
        words.append([words[i - NK][j] ^ temp[j] for j in range(4)])

    # Her 4 kelime bir tur anahtarı; sütun öncelikli düz listeye çevrilir.
    return [sum(words[4 * r: 4 * r + 4], []) for r in range(NR + 1)]


# ---------------------------------------------------------------------------
# Tek blok şifreleme / çözme
# ---------------------------------------------------------------------------

def encrypt_block(block: bytes, round_keys: list[list[int]]) -> bytes:
    if len(block) != 16:
        raise ValueError("AES blok boyutu 16 byte olmalı")
    state = list(block)
    add_round_key(state, round_keys[0])
    for rnd in range(1, NR):
        sub_bytes(state)
        shift_rows(state)
        mix_columns(state)
        add_round_key(state, round_keys[rnd])
    sub_bytes(state)
    shift_rows(state)
    add_round_key(state, round_keys[NR])
    return bytes(state)


def decrypt_block(block: bytes, round_keys: list[list[int]]) -> bytes:
    if len(block) != 16:
        raise ValueError("AES blok boyutu 16 byte olmalı")
    state = list(block)
    add_round_key(state, round_keys[NR])
    for rnd in range(NR - 1, 0, -1):
        inv_shift_rows(state)
        inv_sub_bytes(state)
        add_round_key(state, round_keys[rnd])
        inv_mix_columns(state)
    inv_shift_rows(state)
    inv_sub_bytes(state)
    add_round_key(state, round_keys[0])
    return bytes(state)
