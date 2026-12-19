#include <shield/crypto/chacha20_poly1305.hpp>

#include <algorithm>
#include <cstring>

#if defined(__aarch64__)
#include <arm_neon.h>
#endif

namespace shield::crypto {
namespace {

inline std::uint32_t read_u32_le(const std::uint8_t* p) noexcept {
    return static_cast<std::uint32_t>(p[0]) |
           (static_cast<std::uint32_t>(p[1]) << 8) |
           (static_cast<std::uint32_t>(p[2]) << 16) |
           (static_cast<std::uint32_t>(p[3]) << 24);
}

inline void write_u32_le(std::uint8_t* p, std::uint32_t v) noexcept {
    p[0] = static_cast<std::uint8_t>(v & 0xffu);
    p[1] = static_cast<std::uint8_t>((v >> 8) & 0xffu);
    p[2] = static_cast<std::uint8_t>((v >> 16) & 0xffu);
    p[3] = static_cast<std::uint8_t>((v >> 24) & 0xffu);
}

inline void write_u64_le(std::uint8_t* p, std::uint64_t v) noexcept {
    write_u32_le(p, static_cast<std::uint32_t>(v & 0xffffffffull));
    write_u32_le(p + 4, static_cast<std::uint32_t>((v >> 32) & 0xffffffffull));
}

inline std::uint32_t rotl32(std::uint32_t x, int n) noexcept {
    return (x << n) | (x >> (32 - n));
}

inline void secure_zero(void* ptr, std::size_t len) noexcept {
    volatile std::uint8_t* p = static_cast<volatile std::uint8_t*>(ptr);
    for (std::size_t i = 0; i < len; ++i) {
        p[i] = 0;
    }
}

inline void quarter_round(std::uint32_t& a,
                          std::uint32_t& b,
                          std::uint32_t& c,
                          std::uint32_t& d) noexcept {
    a += b;
    d ^= a;
    d = rotl32(d, 16);

    c += d;
    b ^= c;
    b = rotl32(b, 12);

    a += b;
    d ^= a;
    d = rotl32(d, 8);

    c += d;
    b ^= c;
    b = rotl32(b, 7);
}

void chacha20_block(const std::array<std::uint8_t, kKeySize>& key,
                    std::uint32_t counter,
                    const std::array<std::uint8_t, kNonceSize>& nonce,
                    std::array<std::uint8_t, 64>& out) noexcept {
    std::uint32_t initial[16] = {
        0x61707865u,
        0x3320646eu,
        0x79622d32u,
        0x6b206574u,
        read_u32_le(key.data() + 0),
        read_u32_le(key.data() + 4),
        read_u32_le(key.data() + 8),
        read_u32_le(key.data() + 12),
        read_u32_le(key.data() + 16),
        read_u32_le(key.data() + 20),
        read_u32_le(key.data() + 24),
        read_u32_le(key.data() + 28),
        counter,
        read_u32_le(nonce.data() + 0),
        read_u32_le(nonce.data() + 4),
        read_u32_le(nonce.data() + 8),
    };

    std::uint32_t w[16];
    std::memcpy(w, initial, sizeof(w));

    for (int i = 0; i < 10; ++i) {
        quarter_round(w[0], w[4], w[8], w[12]);
        quarter_round(w[1], w[5], w[9], w[13]);
        quarter_round(w[2], w[6], w[10], w[14]);
        quarter_round(w[3], w[7], w[11], w[15]);
        quarter_round(w[0], w[5], w[10], w[15]);
        quarter_round(w[1], w[6], w[11], w[12]);
        quarter_round(w[2], w[7], w[8], w[13]);
        quarter_round(w[3], w[4], w[9], w[14]);
    }

    for (int i = 0; i < 16; ++i) {
        write_u32_le(out.data() + i * 4, w[i] + initial[i]);
    }
    secure_zero(w, sizeof(w));
    secure_zero(initial, sizeof(initial));
}

#if defined(__aarch64__)
inline uint32x4_t rotl16_u32(uint32x4_t x) noexcept {
    return vreinterpretq_u32_u16(vrev32q_u16(vreinterpretq_u16_u32(x)));
}

inline uint32x4_t rotl12_u32(uint32x4_t x) noexcept {
    return veorq_u32(vshlq_n_u32(x, 12), vshrq_n_u32(x, 20));
}

inline uint32x4_t rotl8_u32(uint32x4_t x, uint8x16_t tbl) noexcept {
    return vreinterpretq_u32_u8(vqtbl1q_u8(vreinterpretq_u8_u32(x), tbl));
}

inline uint32x4_t rotl7_u32(uint32x4_t x) noexcept {
    return veorq_u32(vshlq_n_u32(x, 7), vshrq_n_u32(x, 25));
}

#define SHIELD_NEON_QR(a, b, c, d, rot8_tbl)                                    do {                                                                    \
        (a) = vaddq_u32((a), (b));                                          \
        (d) = veorq_u32((d), (a));                                          \
        (d) = rotl16_u32((d));                                              \
        (c) = vaddq_u32((c), (d));                                          \
        (b) = veorq_u32((b), (c));                                          \
        (b) = rotl12_u32((b));                                              \
        (a) = vaddq_u32((a), (b));                                          \
        (d) = veorq_u32((d), (a));                                          \
        (d) = rotl8_u32((d), (rot8_tbl));                                   \
        (c) = vaddq_u32((c), (d));                                          \
        (b) = veorq_u32((b), (c));                                          \
        (b) = rotl7_u32((b));                                               \
    } while (0)

void chacha20_xor_4blocks_neon(const std::array<std::uint8_t, kKeySize>& key,
                               std::uint32_t counter,
                               const std::array<std::uint8_t, kNonceSize>& nonce,
                               const std::uint8_t* input,
                               std::uint8_t* output) noexcept {
    static constexpr std::uint8_t kRot8Table[16] = {
        3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14,
    };
    const uint8x16_t rot8_tbl = vld1q_u8(kRot8Table);

    uint32x4_t init[16] = {
        vdupq_n_u32(0x61707865u),
        vdupq_n_u32(0x3320646eu),
        vdupq_n_u32(0x79622d32u),
        vdupq_n_u32(0x6b206574u),
        vdupq_n_u32(read_u32_le(key.data() + 0)),
        vdupq_n_u32(read_u32_le(key.data() + 4)),
        vdupq_n_u32(read_u32_le(key.data() + 8)),
        vdupq_n_u32(read_u32_le(key.data() + 12)),
        vdupq_n_u32(read_u32_le(key.data() + 16)),
        vdupq_n_u32(read_u32_le(key.data() + 20)),
        vdupq_n_u32(read_u32_le(key.data() + 24)),
        vdupq_n_u32(read_u32_le(key.data() + 28)),
        uint32x4_t{counter, counter + 1u, counter + 2u, counter + 3u},
        vdupq_n_u32(read_u32_le(nonce.data() + 0)),
        vdupq_n_u32(read_u32_le(nonce.data() + 4)),
        vdupq_n_u32(read_u32_le(nonce.data() + 8)),
    };

    uint32x4_t w[16];
    for (int i = 0; i < 16; ++i) {
        w[i] = init[i];
    }

    for (int i = 0; i < 10; ++i) {
        SHIELD_NEON_QR(w[0], w[4], w[8], w[12], rot8_tbl);
        SHIELD_NEON_QR(w[1], w[5], w[9], w[13], rot8_tbl);
        SHIELD_NEON_QR(w[2], w[6], w[10], w[14], rot8_tbl);
        SHIELD_NEON_QR(w[3], w[7], w[11], w[15], rot8_tbl);
        SHIELD_NEON_QR(w[0], w[5], w[10], w[15], rot8_tbl);
        SHIELD_NEON_QR(w[1], w[6], w[11], w[12], rot8_tbl);
        SHIELD_NEON_QR(w[2], w[7], w[8], w[13], rot8_tbl);
        SHIELD_NEON_QR(w[3], w[4], w[9], w[14], rot8_tbl);
    }

    for (int i = 0; i < 16; ++i) {
        w[i] = vaddq_u32(w[i], init[i]);
    }

    for (int g = 0; g < 4; ++g) {
        const uint32x4_t r0 = w[4 * g + 0];
        const uint32x4_t r1 = w[4 * g + 1];
        const uint32x4_t r2 = w[4 * g + 2];
        const uint32x4_t r3 = w[4 * g + 3];

        const uint32x4_t t0 = vtrn1q_u32(r0, r1);
        const uint32x4_t t1 = vtrn2q_u32(r0, r1);
        const uint32x4_t t2 = vtrn1q_u32(r2, r3);
        const uint32x4_t t3 = vtrn2q_u32(r2, r3);

        const uint8x16_t k0 = vreinterpretq_u8_u64(
            vzip1q_u64(vreinterpretq_u64_u32(t0), vreinterpretq_u64_u32(t2)));
        const uint8x16_t k1 = vreinterpretq_u8_u64(
            vzip1q_u64(vreinterpretq_u64_u32(t1), vreinterpretq_u64_u32(t3)));
        const uint8x16_t k2 = vreinterpretq_u8_u64(
            vzip2q_u64(vreinterpretq_u64_u32(t0), vreinterpretq_u64_u32(t2)));
        const uint8x16_t k3 = vreinterpretq_u8_u64(
            vzip2q_u64(vreinterpretq_u64_u32(t1), vreinterpretq_u64_u32(t3)));

        const std::size_t col = static_cast<std::size_t>(g) * 16;
        vst1q_u8(output + 0 * 64 + col, veorq_u8(vld1q_u8(input + 0 * 64 + col), k0));
        vst1q_u8(output + 1 * 64 + col, veorq_u8(vld1q_u8(input + 1 * 64 + col), k1));
        vst1q_u8(output + 2 * 64 + col, veorq_u8(vld1q_u8(input + 2 * 64 + col), k2));
        vst1q_u8(output + 3 * 64 + col, veorq_u8(vld1q_u8(input + 3 * 64 + col), k3));
    }

    secure_zero(w, sizeof(w));
    secure_zero(init, sizeof(init));
}

#undef SHIELD_NEON_QR
#endif

void chacha20_xor_stream(const std::array<std::uint8_t, kKeySize>& key,
                         std::uint32_t initial_counter,
                         const std::array<std::uint8_t, kNonceSize>& nonce,
                         const std::uint8_t* input,
                         std::size_t len,
                         std::vector<std::uint8_t>& output) noexcept {
    output.resize(len);
    std::array<std::uint8_t, 64> block{};
    std::uint32_t counter = initial_counter;
    std::size_t offset = 0;
#if defined(__aarch64__)
    while (offset + 256 <= len) {
        chacha20_xor_4blocks_neon(key, counter, nonce, input + offset, output.data() + offset);
        offset += 256;
        counter += 4;
    }
#endif
    while (offset < len) {
        chacha20_block(key, counter, nonce, block);
        const std::size_t chunk = std::min<std::size_t>(64, len - offset);
        for (std::size_t i = 0; i < chunk; ++i) {
            output[offset + i] = input[offset + i] ^ block[i];
        }
        offset += chunk;
        ++counter;
    }
    secure_zero(block.data(), block.size());
}

class Poly1305 final {
public:
    explicit Poly1305(const std::uint8_t key[32]) noexcept {
        std::uint8_t r[16];
        std::memcpy(r, key, 16);
        r[3] &= 15;
        r[7] &= 15;
        r[11] &= 15;
        r[15] &= 15;
        r[4] &= 252;
        r[8] &= 252;
        r[12] &= 252;

        const std::uint64_t t0 = read_u32_le(r + 0);
        const std::uint64_t t1 = read_u32_le(r + 4);
        const std::uint64_t t2 = read_u32_le(r + 8);
        const std::uint64_t t3 = read_u32_le(r + 12);

        r0_ = t0 & 0x03ffffffull;
        r1_ = ((t0 >> 26) | (t1 << 6)) & 0x03ffffffull;
        r2_ = ((t1 >> 20) | (t2 << 12)) & 0x03ffffffull;
        r3_ = ((t2 >> 14) | (t3 << 18)) & 0x03ffffffull;
        r4_ = (t3 >> 8) & 0x03ffffffull;

        s1_ = r1_ * 5ull;
        s2_ = r2_ * 5ull;
        s3_ = r3_ * 5ull;
        s4_ = r4_ * 5ull;

        pad_[0] = read_u32_le(key + 16);
        pad_[1] = read_u32_le(key + 20);
        pad_[2] = read_u32_le(key + 24);
        pad_[3] = read_u32_le(key + 28);

        secure_zero(r, sizeof(r));
    }

    ~Poly1305() noexcept {
        secure_zero(&r0_, sizeof(r0_));
        secure_zero(&r1_, sizeof(r1_));
        secure_zero(&r2_, sizeof(r2_));
        secure_zero(&r3_, sizeof(r3_));
        secure_zero(&r4_, sizeof(r4_));
        secure_zero(&s1_, sizeof(s1_));
        secure_zero(&s2_, sizeof(s2_));
        secure_zero(&s3_, sizeof(s3_));
        secure_zero(&s4_, sizeof(s4_));
        secure_zero(pad_, sizeof(pad_));
    }

    void update_block(const std::uint8_t* data, std::size_t len) noexcept {
        std::uint8_t buf[17]{};
        std::memcpy(buf, data, len);
        buf[len] = 1;

        const std::uint64_t n0 = static_cast<std::uint64_t>(read_u32_le(buf + 0)) & 0x03ffffffull;
        const std::uint64_t n1 =
            (static_cast<std::uint64_t>(read_u32_le(buf + 3)) >> 2) & 0x03ffffffull;
        const std::uint64_t n2 =
            (static_cast<std::uint64_t>(read_u32_le(buf + 6)) >> 4) & 0x03ffffffull;
        const std::uint64_t n3 =
            (static_cast<std::uint64_t>(read_u32_le(buf + 9)) >> 6) & 0x03ffffffull;
        const std::uint64_t n4 = static_cast<std::uint64_t>(read_u32_le(buf + 13));

        const std::uint64_t h0 = h0_ + n0;
        const std::uint64_t h1 = h1_ + n1;
        const std::uint64_t h2 = h2_ + n2;
        const std::uint64_t h3 = h3_ + n3;
        const std::uint64_t h4 = h4_ + n4;

        const std::uint64_t d0 = h0 * r0_ + h1 * s4_ + h2 * s3_ + h3 * s2_ + h4 * s1_;
        std::uint64_t d1 = h0 * r1_ + h1 * r0_ + h2 * s4_ + h3 * s3_ + h4 * s2_;
        std::uint64_t d2 = h0 * r2_ + h1 * r1_ + h2 * r0_ + h3 * s4_ + h4 * s3_;
        std::uint64_t d3 = h0 * r3_ + h1 * r2_ + h2 * r1_ + h3 * r0_ + h4 * s4_;
        std::uint64_t d4 = h0 * r4_ + h1 * r3_ + h2 * r2_ + h3 * r1_ + h4 * r0_;

        std::uint64_t c = d0 >> 26;
        h0_ = d0 & 0x03ffffffull;
        d1 += c;
        c = d1 >> 26;
        h1_ = d1 & 0x03ffffffull;
        d2 += c;
        c = d2 >> 26;
        h2_ = d2 & 0x03ffffffull;
        d3 += c;
        c = d3 >> 26;
        h3_ = d3 & 0x03ffffffull;
        d4 += c;
        c = d4 >> 26;
        h4_ = d4 & 0x03ffffffull;
        h0_ += c * 5ull;
        c = h0_ >> 26;
        h0_ &= 0x03ffffffull;
        h1_ += c;
    }

    void update_padded(const std::uint8_t* data, std::size_t len) noexcept {
        std::size_t offset = 0;
        while (offset + 16 <= len) {
            update_block(data + offset, 16);
            offset += 16;
        }
        if (offset < len) {
            std::uint8_t padded[16]{};
            std::memcpy(padded, data + offset, len - offset);
            update_block(padded, 16);
        }
    }

    std::array<std::uint8_t, kTagSize> finish() noexcept {
        std::uint64_t h0 = h0_;
        std::uint64_t h1 = h1_;
        std::uint64_t h2 = h2_;
        std::uint64_t h3 = h3_;
        std::uint64_t h4 = h4_;

        std::uint64_t c = h1 >> 26;
        h1 &= 0x03ffffffull;
        h2 += c;
        c = h2 >> 26;
        h2 &= 0x03ffffffull;
        h3 += c;
        c = h3 >> 26;
        h3 &= 0x03ffffffull;
        h4 += c;
        c = h4 >> 26;
        h4 &= 0x03ffffffull;
        h0 += c * 5ull;
        c = h0 >> 26;
        h0 &= 0x03ffffffull;
        h1 += c;

        std::uint64_t g0 = h0 + 5ull;
        c = g0 >> 26;
        g0 &= 0x03ffffffull;
        std::uint64_t g1 = h1 + c;
        c = g1 >> 26;
        g1 &= 0x03ffffffull;
        std::uint64_t g2 = h2 + c;
        c = g2 >> 26;
        g2 &= 0x03ffffffull;
        std::uint64_t g3 = h3 + c;
        c = g3 >> 26;
        g3 &= 0x03ffffffull;
        const std::uint64_t g4 = h4 + c - (1ull << 26);

        const std::uint64_t mask = (g4 >> 63) - 1ull;
        const std::uint64_t keep_mask = ~mask;
        h0 = (h0 & keep_mask) | (g0 & mask);
        h1 = (h1 & keep_mask) | (g1 & mask);
        h2 = (h2 & keep_mask) | (g2 & mask);
        h3 = (h3 & keep_mask) | (g3 & mask);
        h4 = (h4 & keep_mask) | (g4 & mask);

        const std::uint32_t f0 = static_cast<std::uint32_t>(h0 | (h1 << 26));
        const std::uint32_t f1 = static_cast<std::uint32_t>((h1 >> 6) | (h2 << 20));
        const std::uint32_t f2 = static_cast<std::uint32_t>((h2 >> 12) | (h3 << 14));
        const std::uint32_t f3 = static_cast<std::uint32_t>((h3 >> 18) | (h4 << 8));

        const std::uint64_t sum0 = static_cast<std::uint64_t>(f0) + pad_[0];
        const std::uint64_t sum1 = static_cast<std::uint64_t>(f1) + pad_[1] + (sum0 >> 32);
        const std::uint64_t sum2 = static_cast<std::uint64_t>(f2) + pad_[2] + (sum1 >> 32);
        const std::uint64_t sum3 = static_cast<std::uint64_t>(f3) + pad_[3] + (sum2 >> 32);

        std::array<std::uint8_t, kTagSize> tag{};
        write_u32_le(tag.data() + 0, static_cast<std::uint32_t>(sum0));
        write_u32_le(tag.data() + 4, static_cast<std::uint32_t>(sum1));
        write_u32_le(tag.data() + 8, static_cast<std::uint32_t>(sum2));
        write_u32_le(tag.data() + 12, static_cast<std::uint32_t>(sum3));
        return tag;
    }

private:
    std::uint64_t r0_{0}, r1_{0}, r2_{0}, r3_{0}, r4_{0};
    std::uint64_t s1_{0}, s2_{0}, s3_{0}, s4_{0};
    std::uint64_t h0_{0}, h1_{0}, h2_{0}, h3_{0}, h4_{0};
    std::uint32_t pad_[4]{0, 0, 0, 0};
};

std::array<std::uint8_t, kTagSize> compute_aead_tag(
    const std::array<std::uint8_t, kKeySize>& key,
    const std::array<std::uint8_t, kNonceSize>& nonce,
    const std::uint8_t* aad,
    std::size_t aad_len,
    const std::uint8_t* ciphertext,
    std::size_t ciphertext_len) noexcept {
    std::array<std::uint8_t, 64> poly_block{};
    chacha20_block(key, 0, nonce, poly_block);

    Poly1305 mac(poly_block.data());
    secure_zero(poly_block.data(), poly_block.size());

    if (aad_len > 0) {
        mac.update_padded(aad, aad_len);
    }
    if (ciphertext_len > 0) {
        mac.update_padded(ciphertext, ciphertext_len);
    }

    std::uint8_t lengths[16];
    write_u64_le(lengths, static_cast<std::uint64_t>(aad_len));
    write_u64_le(lengths + 8, static_cast<std::uint64_t>(ciphertext_len));
    mac.update_block(lengths, 16);
    return mac.finish();
}

bool constant_time_eq_16(const std::array<std::uint8_t, kTagSize>& a,
                         const std::array<std::uint8_t, kTagSize>& b) noexcept {
    volatile std::uint8_t diff = 0;
    for (std::size_t i = 0; i < kTagSize; ++i) {
        diff = static_cast<std::uint8_t>(diff | (a[i] ^ b[i]));
    }
    return diff == 0;
}

}  // namespace

std::array<std::uint8_t, kNonceSize> derive_section_nonce(
    const std::array<std::uint8_t, kNonceSize>& base_nonce,
    std::uint32_t section_index) noexcept {
    auto nonce = base_nonce;
    nonce[0] ^= static_cast<std::uint8_t>(section_index & 0xffu);
    nonce[1] ^= static_cast<std::uint8_t>((section_index >> 8) & 0xffu);
    nonce[2] ^= static_cast<std::uint8_t>((section_index >> 16) & 0xffu);
    nonce[3] ^= static_cast<std::uint8_t>((section_index >> 24) & 0xffu);
    return nonce;
}

Status chacha20_poly1305_encrypt(
    const std::array<std::uint8_t, kKeySize>& key,
    const std::array<std::uint8_t, kNonceSize>& nonce,
    const std::uint8_t* aad,
    std::size_t aad_len,
    const std::uint8_t* plaintext,
    std::size_t plaintext_len,
    std::vector<std::uint8_t>& ciphertext_out,
    std::array<std::uint8_t, kTagSize>& tag_out) noexcept {
    if ((aad_len > 0 && aad == nullptr) || (plaintext_len > 0 && plaintext == nullptr)) {
        return Status::kInvalidArgument;
    }
    chacha20_xor_stream(key, 1, nonce, plaintext, plaintext_len, ciphertext_out);
    tag_out = compute_aead_tag(
        key,
        nonce,
        aad,
        aad_len,
        ciphertext_out.data(),
        ciphertext_out.size());
    return Status::kOk;
}

Status chacha20_poly1305_decrypt(
    const std::array<std::uint8_t, kKeySize>& key,
    const std::array<std::uint8_t, kNonceSize>& nonce,
    const std::uint8_t* aad,
    std::size_t aad_len,
    const std::uint8_t* ciphertext,
    std::size_t ciphertext_len,
    const std::array<std::uint8_t, kTagSize>& tag,
    std::vector<std::uint8_t>& plaintext_out) noexcept {
    if ((aad_len > 0 && aad == nullptr) || (ciphertext_len > 0 && ciphertext == nullptr)) {
        return Status::kInvalidArgument;
    }
    const auto expected_tag =
        compute_aead_tag(key, nonce, aad, aad_len, ciphertext, ciphertext_len);
    if (!constant_time_eq_16(expected_tag, tag)) {
        plaintext_out.clear();
        return Status::kAuthFailed;
    }
    chacha20_xor_stream(key, 1, nonce, ciphertext, ciphertext_len, plaintext_out);
    return Status::kOk;
}

}  // namespace shield::crypto
