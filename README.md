# Stream Cipher Encryption and Attack Simulator

Educational project for **Introduction to Cryptography**, BS Semester VII (Artifact 7).
CASPAM / BZU, Academic Session 2023-27. Instructor: Syed Ahtsham Ul Haq.

**Authors:** Noor Fatima (BSE-23-02), Iqra Azeem (BSE-23-15)

> **Warning:** The toy keystream generator in this project is INSECURE and is for
> teaching only. Never use it to protect real data.

## What it does
- XOR stream encryption and decryption (`C = M xor S`)
- A toy keystream generator (insecure, for hand-checkable examples)
- Keystream-reuse attack: `C1 xor C2 = M1 xor M2`
- Known-plaintext recovery and crib dragging
- ChaCha20 (RFC 8439) with a unique-nonce demo and a nonce-reuse demo
- A Flask JSON API that exposes the same functions

## Project files
| File | Purpose |
|---|---|
| `stream_sim.py` | Core functions and the interactive command-line simulator |
| `app.py` | Flask backend (JSON API) |
| `test_stream_sim.py` | 11 tests for the core code |
| `test_api.py` | 9 tests for the API |
| `requirements.txt` | Python dependencies |

## Setup (Windows, VS Code terminal)
```
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```
On Mac/Linux use `source venv/bin/activate` instead of the second line.

`cryptography` is optional. If your system blocks it, the program uses a built-in
pure-Python ChaCha20 (RFC 8439) automatically.

## Run
```
python stream_sim.py          # interactive demos (menu 1-4)
python app.py                 # API at http://127.0.0.1:5000
python test_stream_sim.py -v  # core tests
python test_api.py -v         # API tests
```

## API endpoints
| Method and path | Purpose |
|---|---|
| `GET /api/health` | Server status |
| `POST /api/toy/encrypt` | Toy XOR encrypt (`message`, `seed`) |
| `POST /api/toy/decrypt` | Toy XOR decrypt (`ciphertext_hex`, `seed`) |
| `POST /api/attack/reuse` | Keystream-reuse attack (`message1`, `message2`, `seed`) |
| `POST /api/attack/crib-drag` | Crib dragging (`c1_hex`, `c2_hex`, `crib`) |
| `POST /api/chacha/encrypt` | ChaCha20 encrypt (random key and nonce if not given) |
| `POST /api/chacha/decrypt` | ChaCha20 decrypt |
| `POST /api/chacha/nonce-demo` | Unique nonce versus reused nonce |

Example (PowerShell):
```
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:5000/api/toy/encrypt -ContentType "application/json" -Body '{"message":"hello","seed":42}'
```

## Limitations
- The toy generator is predictable and has a 32-bit state.
- The API runs in debug mode with no authentication or HTTPS; it is for local demonstration only.
- All data used in experiments is synthetic.

## References
- RFC 8439, ChaCha20 and Poly1305 for IETF Protocols
- https://cryptography.io/
- https://csrc.nist.gov/