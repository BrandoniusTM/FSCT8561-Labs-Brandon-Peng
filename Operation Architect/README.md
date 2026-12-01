# Operation Architect | FSCT 8561 final exam learning project

An **authorized localhost-only** evidence-recovery and encrypted-delivery system. The code is an educational implementation that must be understood, tested, and demonstrated by the student. It makes **no claim** that the instructor's hidden manifesto was recovered unless the extractor finds the exact terminal signature and saves a verified file.

## What it does

1. `client.py scan` scans five local TCP ports, identifies the TLS receiver and logs observations.
2. `client.py extract evidence.png` inspects the pixel LSBs of the supplied **unchanged** image. It saves `architect_manifesto.txt` only if a credible message terminating with `The Architect` is recovered. Otherwise it fails clearly, leaving the original untouched.
3. `server.py` listens on `127.0.0.1:8766` using TLS (a locally generated certificate). Server requires a PBKDF2-hashed password AND a fresh six-digit TOTP code before accepting evidence.
4. `client.py send architect_manifesto.txt` encrypts the recovered bytes with Fernet before sending via the TLS socket in bounded newline-framed JSON. The server verifies Fernet authenticity, checks the plaintext SHA-256 digest and signature, and only then writes an atomic output file.
5. Logs omit raw passwords, OTPs, Fernet keys, and evidence plaintext.

## Kali Linux setup

```bash
cd ~/Projects/Operation_Architect
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python3 setup_lab.py
```

Choose a **new 12+ character TEST password**, configure the printed TOTP secret in your authenticator, and never include either in your submitted code, screenshots, or report. The setup writes `account.json`, `server.key`, `server.crt`, and `shared_evidence.key`. Those are private lab secrets and must **not** be submitted.

On a second Kali terminal:

```bash
cd ~/Projects/Operation_Architect && source .venv/bin/activate
python3 server.py
```

On a third terminal:

```bash
cd ~/Projects/Operation_Architect && source .venv/bin/activate
python3 client.py scan
python3 client.py extract evidence.png
# ONLY if extraction succeeded:
python3 client.py send architect_manifesto.txt
# or, using a verified original image:
python3 client.py run evidence.png
```

**Evidence.png:** Copy the *original binary PNG* into the project folder. Do not screenshot, crop, resave, paste into documents, use a canvas conversion, or recompress it: steganography relies on preserving exact pixel data. A copy containing a Firefox `deBG` chunk may have been transformed; verify its SHA-256 and if extraction fails reacquire the true original. If you cannot recover the instructor message, report the issue honestly and do **not** submit practice text as the recovered manifesto.

### For teaching and testing without the professor's payload

To demonstrate the method against a clearly labelled synthetic test image:

```bash
python3 -c "from stego import make_fixture; make_fixture('fixture_practice.png')"
python3 client.py extract fixture_practice.png --output fixture_practice.txt
```

`fixture_practice.txt` is **invented fixture data** and **must not be called the recovered professor evidence**. To exercise encryption and delivery using it during local component testing, run `python3 client.py send fixture_practice.txt`. Only an actual recovered `architect_manifesto.txt` can satisfy exam T04/T12 for the original supplied image.

## Testing

```bash
python3 -m unittest discover -s tests -v
```

See `TESTING_GUIDE.md` for T01-T15, including the real traffic-capture test (T09), manual validation of the professor's original image (T04), and extra security tests.

## Why TLS AND Fernet?

TLS protects credentials and socket data during transmission and validates the local server certificate. Fernet provides independently authenticated encryption of the evidence payload. The shared Fernet key is created during setup and available to both client and server from a **pre-provisioned local file, not transmitted across the socket**. A real remote deployment would require protected offline provisioning or a secrets-management/KMS service, a CA-issued certificate, strong access control, and persistent replay protections.

## Security limits

This is a localhost teaching system. One locally generated certificate is pinned by the client; there is no public CA. Account information and the symmetric key must be protected on disk. The server holds used TOTP time steps only in memory, so a restart resets that memory. Rate limiting is basic. The local scanner does not identify arbitrary third-party service versions and never targets public IPs. LSB extraction is a best-effort method and fails on unrecognized embed formats or altered images. A high rate or an open port is not proof of an exploit.

## Submission packaging

Submit source `.py` files, `requirements.txt`, `README.md`, `TESTING_GUIDE.md`, the final report and evidence screenshots according to the instructor's directions. Do not include `.venv`, `account.json`, `server.key`, `shared_evidence.key`, `received/`, login logs or real OTP screenshots. The exam requires a **live demonstration**; plan to run the real tests and explain the code.
