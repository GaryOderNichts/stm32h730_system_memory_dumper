/**
 * STM32 candidate bruteforcer.
 * Created in 2025 by GaryOderNichts.
 * 
 * Compiled with `gcc bruteforcer.c -maes -O3 -o bruteforcer`
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <wmmintrin.h>
#include <sys/random.h>

#define OTFD_REGION_VERSION 0x0
#define OTFD_REGION_ID      0x0
#define OTFD_REGION_START   0x90002000

#define TARGET_VALUE        0x1ff04209
#define ADDRESS_START       0x24000000
#define ADDRESS_END         0x2401FFFF
#define ADDRESS_ALIGNMENT   0x1000
#define THUMB_BIT           0x1

static void aes128_encrypt(const uint8_t *key, const uint8_t *plaintext, uint8_t *ciphertext);

int main(int argc, char const *argv[])
{
    uint32_t key[4], reversed_key[4];
    uint32_t nonce[2], iv[4];
    uint32_t result[4];
    uint32_t value, tmp;

    // Start guessing
    while (1) {
        // Fill in random key and nonce
        if (getrandom(key, sizeof(key), 0) != sizeof(key)) {
            fprintf(stderr, "getrandom failed\n");
            continue;
        }
        if (getrandom(nonce, sizeof(nonce), 0) != sizeof(nonce)) {
            fprintf(stderr, "getrandom failed\n");
            continue;
        }

        // swap key words
        reversed_key[0] = __builtin_bswap32(key[3]);
        reversed_key[1] = __builtin_bswap32(key[2]);
        reversed_key[2] = __builtin_bswap32(key[1]);
        reversed_key[3] = __builtin_bswap32(key[0]);

        // fill in iv (documented in AN5281)
        iv[0] = __builtin_bswap32(nonce[1]);
        iv[1] = __builtin_bswap32(nonce[0]);
        iv[2] = __builtin_bswap32(OTFD_REGION_VERSION); // version
        iv[3] = __builtin_bswap32((OTFD_REGION_START >> 4) | (OTFD_REGION_ID << 28)); // ext memory address and id

        // Encrypt the IV to get bitstream
        aes128_encrypt((const uint8_t*) reversed_key, (const uint8_t*) iv, (uint8_t*) result);

        // swap result words
        tmp = __builtin_bswap32(result[0]); result[0] = __builtin_bswap32(result[3]); result[3] = tmp;
        tmp = __builtin_bswap32(result[1]); result[1] = __builtin_bswap32(result[2]); result[2] = tmp;

        value = result[0] ^ TARGET_VALUE;
        if (value >= ADDRESS_START && value <= ADDRESS_END && (value & (ADDRESS_ALIGNMENT-1)) == THUMB_BIT) {
            // Found candidate
            printf("Candidate: %08x Key: %08x %08x %08x %08x Nonce: %08x %08x\n",
                value & ~THUMB_BIT,
                key[0], key[1], key[2], key[3],
                nonce[0], nonce[1]
            );
        }
    }

    return 0;
}

// From https://stackoverflow.com/a/32313659/11511475
#define AES_128_key_exp(k, rcon) aes128_key_expansion(k, _mm_aeskeygenassist_si128(k, rcon))
static __m128i aes128_key_expansion(__m128i key, __m128i keygened)
{
    keygened = _mm_shuffle_epi32(keygened, _MM_SHUFFLE(3,3,3,3));
    key = _mm_xor_si128(key, _mm_slli_si128(key, 4));
    key = _mm_xor_si128(key, _mm_slli_si128(key, 4));
    key = _mm_xor_si128(key, _mm_slli_si128(key, 4));
    return _mm_xor_si128(key, keygened);
}

static void aes128_encrypt(const uint8_t *key, const uint8_t *plaintext, uint8_t *ciphertext)
{
    // Start by loading the key
    __m128i aes_key_schedule[11];
    aes_key_schedule[0] = _mm_loadu_si128((const __m128i*) key);
    aes_key_schedule[1] = AES_128_key_exp(aes_key_schedule[0], 0x01);
    aes_key_schedule[2] = AES_128_key_exp(aes_key_schedule[1], 0x02);
    aes_key_schedule[3] = AES_128_key_exp(aes_key_schedule[2], 0x04);
    aes_key_schedule[4] = AES_128_key_exp(aes_key_schedule[3], 0x08);
    aes_key_schedule[5] = AES_128_key_exp(aes_key_schedule[4], 0x10);
    aes_key_schedule[6] = AES_128_key_exp(aes_key_schedule[5], 0x20);
    aes_key_schedule[7] = AES_128_key_exp(aes_key_schedule[6], 0x40);
    aes_key_schedule[8] = AES_128_key_exp(aes_key_schedule[7], 0x80);
    aes_key_schedule[9] = AES_128_key_exp(aes_key_schedule[8], 0x1B);
    aes_key_schedule[10] = AES_128_key_exp(aes_key_schedule[9], 0x36);

    // Load plaintext
    __m128i m = _mm_loadu_si128((const __m128i *) plaintext);

    // Encrypt block
    m = _mm_xor_si128(m, aes_key_schedule[0]);
    m = _mm_aesenc_si128(m, aes_key_schedule[1]);
    m = _mm_aesenc_si128(m, aes_key_schedule[2]);
    m = _mm_aesenc_si128(m, aes_key_schedule[3]);
    m = _mm_aesenc_si128(m, aes_key_schedule[4]);
    m = _mm_aesenc_si128(m, aes_key_schedule[5]);
    m = _mm_aesenc_si128(m, aes_key_schedule[6]);
    m = _mm_aesenc_si128(m, aes_key_schedule[7]);
    m = _mm_aesenc_si128(m, aes_key_schedule[8]);
    m = _mm_aesenc_si128(m, aes_key_schedule[9]);
    m = _mm_aesenclast_si128(m, aes_key_schedule[10]);

    // Store cyphertext
    _mm_storeu_si128((__m128i *) ciphertext, m);
}
