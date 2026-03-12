__constant uchar BASE64_TABLE[64] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

inline int match_suffix(const uchar pubkey[32], __global const uchar *suffix, const uint suffix_len) {
    uchar tail[6];
    tail[0] = BASE64_TABLE[((pubkey[27] & 0x0f) << 2) | (pubkey[28] >> 6)];
    tail[1] = BASE64_TABLE[(pubkey[28] & 0x3f)];
    tail[2] = BASE64_TABLE[(pubkey[29] >> 2)];
    tail[3] = BASE64_TABLE[((pubkey[29] & 0x03) << 4) | (pubkey[30] >> 4)];
    tail[4] = BASE64_TABLE[((pubkey[30] & 0x0f) << 2) | (pubkey[31] >> 6)];
    tail[5] = BASE64_TABLE[(pubkey[31] & 0x3f)];

    const uint offset = 6 - suffix_len;
    for (uint i = 0; i < suffix_len; i++) {
        if (tail[offset + i] != suffix[i]) {
            return 0;
        }
    }
    return 1;
}

__kernel void generate_ed25519_key(
    __global uchar *match_private_key,
    __global uchar *match_public_key,
    __global uint *hit_index,
    __global const uchar *key_root,
    __global const uchar *suffix,
    const uint suffix_len,
    const ulong counter_base,
    const uint keys_per_thread
) {
    const size_t thread = get_global_id(0);
    const ulong global_size = (ulong)get_global_size(0);

    for (uint iter = 0; iter < keys_per_thread; iter++) {
        if (*hit_index != 0xffffffffu) {
            return;
        }

        const ulong counter = counter_base + (ulong)thread + ((ulong)iter * global_size);
        uchar key[32];
        for (size_t i = 0; i < 32; i++) {
            key[i] = key_root[i];
        }
        *((ulong *)key) += counter;

        u32 in[32] = { 0 };
        uchar hash[64];

        sha512_ctx_t keystate;
        sha512_init(&keystate);
        to_32bytes_sha2_input(in, key);
        sha512_update(&keystate, in, 32);
        sha512_final(&keystate);
        from_sha512_result(hash, keystate.h);

        hash[0] &= 248;
        hash[31] &= 127;
        hash[31] |= 0x40;

        bignum256modm a;
        ge25519 ALIGN(16) A;
        expand256_modm(a, hash, 32);
        ge25519_scalarmult_base_niels(&A, a);

        uchar pubkey[32];
        ge25519_pack(pubkey, &A);

        if (!match_suffix(pubkey, suffix, suffix_len)) {
            continue;
        }

        const uint prev = atomic_cmpxchg((volatile __global uint *)hit_index, 0xffffffffu, (uint)counter);
        if (prev == 0xffffffffu) {
            for (int i = 0; i < 32; i++) {
                match_private_key[i] = key[i];
                match_public_key[i] = pubkey[i];
            }
            return;
        }
    }
}
