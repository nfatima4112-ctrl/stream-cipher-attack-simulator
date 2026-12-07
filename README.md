# Stream Cipher Encryption and Attack Simulator

Educational cryptography project. The toy XOR cipher is deliberately insecure and must never protect real data.

## Project files
- `app.py` — Flask backend and API.
- `index.html` — web interface.
- `stream_sim.py` — cipher demonstrations and helper functions.
- `test_api.py`, `test_stream_sim.py` — tests.
- `requirements.txt` — Python dependencies.

## Run locally on Windows (VS Code)

Open the project folder in VS Code, then run these commands in Terminal:

```powershell
py -m venv venv
venv\Scripts\activate
py -m pip install -r requirements.txt
py app.py
```

Then open this exact address in your browser:

`http://127.0.0.1:5000/`

Keep the terminal window open while using Encrypt and Decrypt. Do not open `index.html` by double-clicking it; use the Flask URL above.

## Run tests

```powershell
py test_stream_sim.py
py test_api.py
```

## Important: GitHub Pages

GitHub Pages hosts static files only. It does not run `app.py` or provide the `/api/...` endpoints. Therefore, Encrypt and Decrypt will show a connection error if you open the GitHub Pages version without a separately deployed Flask backend.

If you deploy the Flask backend to a Python hosting service, edit `index.html` and set:

```javascript
const API_BASE = 'https://YOUR-DEPLOYED-BACKEND-URL';
```

Replace the example with the real HTTPS backend URL. The backend must allow cross-origin requests from your GitHub Pages site (CORS). For local use, leave `API_BASE` as an empty string.

## API endpoints
- `GET /api/health`
- `POST /api/toy/encrypt`
- `POST /api/toy/decrypt`
- `POST /api/attack/reuse`
- `POST /api/attack/crib-drag`
- `POST /api/chacha/encrypt`
- `POST /api/chacha/decrypt`
- `POST /api/chacha/nonce-demo`

## Security note
The toy keystream generator is predictable and intended only for classroom demonstrations. Use established, authenticated cryptographic libraries for real applications.