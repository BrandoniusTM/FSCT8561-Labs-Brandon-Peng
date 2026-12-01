# Testing guide — student-friendly explanations

**Important distinction:** The 15 Python tests use a synthetic, clearly marked test message to check the code. They **do not** prove the professor's real `evidence.png` has been recovered. Complete T04 and the original-image version of T12 only after verifying the instructor's exact image.

## Before testing

1. Activate the virtual environment and install dependencies.
2. Run `python3 setup_lab.py` once; configure the generated secret in your authenticator. Never screenshot the secret or your OTP.
3. In Terminal 1, run `python3 server.py`.
4. In Terminal 2, run `python3 client.py scan` and record the service/port results.
5. In Terminal 3, run `python3 client.py extract evidence.png`. Only proceed to `send` if a complete message was verified.
6. In Terminal 4, run `python3 -m unittest discover -s tests -v` to check component security.
7. Take **real screenshots or terminal logs** of the test results, masking secrets.

## Mandatory test matrix and expected evidence

| ID | How to test | Expected result | Automated check? |
|---|---|---|---|
| T01 | Run client `scan` with TLS server running | 8766 open, receiver identified, TLS version logged | Yes (ephemeral test port) |
| T02 | Stop server, rerun `scan` | Receiver not available; no unsafe send | Yes |
| T03 | Run extractor on a blank valid PNG | No false extraction; no output file | Yes |
| T04 | Run extractor on the exact original instructor PNG | Complete signed manifesto saved as `architect_manifesto.txt` | **NOT VERIFIED** for supplied image; synthetic fixture passes |
| T05 | Correct test password and current TOTP | AUTHENTICATED | Yes |
| T06 | Wrong password, even with a currently valid OTP available | AUTH_FAILED, no authorization | Yes |
| T07 | Correct password with an old TOTP | OTP_FAILED | Yes |
| T08 | Send evidence command without login | UNAUTHORIZED; no file | Yes |
| T09 | Send through local TCP capture proxy or use tcpdump on loopback | Captured network bytes contain no plaintext manifesto or password | Yes, local transparent TCP relay captures encrypted bytes |
| T10 | Change one byte in Fernet token | INTEGRITY_FAILED; no file stored | Yes |
| T11 | Disconnect after half a JSON frame | No successful acknowledgment and no file | Yes |
| T12 | Full extract/auth/encrypt/transfer/decrypt/hash compare | Both SHA-256 values equal and received file identical | Yes on synthetic fixture; **real image remains unverified** |

### Three additional, meaningfully different tests

| ID | Why this matters | Test | Expected result |
|---|---|---|---|
| T13 | Malformed JSON could crash the command processor | Send `{not-valid-json}` | BAD_JSON response, server remains running |
| T14 | A stolen used OTP could be replayed | Reuse an accepted six-digit code in a new session | OTP_FAILED |
| T15 | Wrong encryption keys must not produce usable output | Encrypt with a separate Fernet key | INTEGRITY_FAILED; no file |

These tests do not involve public scanning, exploit attempts, or actual patient information.

## How to capture T09 on Kali manually

On the Kali VM **after starting the TLS receiver** run (requires your own authorized localhost loopback):

```bash
sudo tcpdump -i lo -s 0 -w t09_tls_capture.pcapng tcp port 8766
```

In another terminal, run `python3 client.py send architect_manifesto.txt` using **only real verified data** (or `fixture_practice.txt` for an explicitly labelled demo). Stop tcpdump with Ctrl+C. Open the capture in Wireshark and inspect the TLS records. The plaintext manifesto and raw password must not appear in the captured network payload. **Never submit decrypted credentials, OTP secrets, or raw key files.**

## Simple student-language test answers

- **T01:** The scan identified the listening server and its TLS service details.
- **T02:** When the server was stopped, the scanner detected that it was not reachable.
- **T03:** The extractor did not incorrectly claim a blank image contained a manifesto.
- **T04:** The synthetic fixture worked, but the professor's image must be recovered independently before this can be marked PASS.
- **T05–T07:** The server accepted both correct login factors and rejected wrong or expired credentials.
- **T08:** The server refused an evidence transfer from a user who had not completed MFA.
- **T09:** Captured TLS bytes did not contain the plaintext practice message or password.
- **T10:** Changing encrypted data made authentication fail, so no corrupted file was stored.
- **T11:** An interrupted transfer did not produce an accepted evidence file.
- **T12:** With the synthetic test message, the received file exactly matched the original bytes and SHA-256.
- **T13–T15:** Invalid JSON, reused MFA codes, and ciphertext made with the wrong key were all rejected.

## Reporting actual outcomes

For each test create a row with `Test ID | How Tested | Expected Result | Actual Result | PASS/FAIL/BLOCKED | Evidence`. Write **BLOCKED** for a required test that you cannot yet perform correctly. Do not fill the evidence column with invented screenshots. The exam explicitly says that screenshots alone are insufficient, so add one short sentence explaining what the output proves.
