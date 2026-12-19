# AES-Lab Benchmark Results

- Key: `ephemeral CSPRNG/PBKDF2 (256-bit, 310000 iter.)`
- Repeats per case: `3`
- PBKDF2-HMAC-SHA256 derivation time: **123.2 ms**

| Size | Mode | Avg Enc (s) | Avg Dec (s) | Enc MB/s | Dec MB/s | Overhead (B) | OK |
|---|---|---:|---:|---:|---:|---:|:--:|
| 1MB | CBC | 0.0151 | 0.0186 | 66.1 | 53.8 | 173 | OK |
| 1MB | GCM | 0.0052 | 0.0213 | 193.0 | 47.0 | 113 | OK |
| 1MB | CTR | 0.0064 | 0.0223 | 156.6 | 44.8 | 146 | OK |
| 10MB | CBC | 0.0479 | 0.0468 | 208.9 | 213.7 | 173 | OK |
| 10MB | GCM | 0.0178 | 0.0331 | 562.2 | 301.8 | 113 | OK |
| 10MB | CTR | 0.0230 | 0.0413 | 435.1 | 242.1 | 146 | OK |
| 100MB | CBC | 0.5428 | 0.6194 | 184.2 | 161.4 | 173 | OK |
| 100MB | GCM | 0.2682 | 0.2515 | 372.9 | 397.6 | 113 | OK |
| 100MB | CTR | 0.3313 | 0.4334 | 301.8 | 230.7 | 146 | OK |
