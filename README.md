# EtherSnake — Static Analysis & IOC Report

Static analysis of the **EtherSnake** / EtherRAT-style Python implant sample set (4-stage Windows execution chain with Ethereum smart-contract dead-drop C2).

> **Status:** Static analysis complete. Dynamic analysis is not included in this publication yet.
> **TLP:** CLEAR
> **This release contains two files:** this summary (`README.md`) and the full report (`IOCs.md`).

No sample code was executed and no C2, Ethereum RPC, or smart-contract queries were made during this analysis.

---

## Files in this release

| File | Description |
|---|---|
| `README.md` | Quick overview, key indicators, detection notes, limitations |
| `IOCs.md` | Complete sanitized static IOC report (sample identification, stage-by-stage indicators, MITRE mapping, starter YARA + Sigma rules, decoded string appendix) |

No malware samples, reconstructed binaries, deobfuscated payload source, JSON/CSV exports, helper scripts, or other companion artifacts are included in this two-file release.

---

## At a glance

Four stages:

1. `.cmd` enterprise-installer masquerade: relaunches minimized with `POSTCFG`, downloads the official Python 3.12.3 embeddable runtime with `curl.exe`, extracts with `tar.exe`, renames `python.exe` to `SharedRuntime\ConfigEngine.exe`, waits for `xBoInRMFWK.py` + `Ac2cwRJF6zPS.bin`, then launches VBS.
2. `run1w7zzg.vbs`: hidden `WScript.Shell.Run` wrapper executing `ConfigEngine.exe xBoInRMFWK.py`.
3. `xBoInRMFWK.py`: 383-byte XOR loader that decrypts `Ac2cwRJF6zPS.bin` and `exec`s the UTF-8 source.
4. Python implant (plaintext observed as `a0501...py`):
   - Resolves its C2 URL from an Ethereum smart contract through nine public JSON-RPC providers (`eth_call`, selector `0x7d434425` = `getString(address)`).
   - Falls back to the hardcoded C2 if blockchain resolution fails.
   - Installs per-user persistence via the Startup folder and an `ONLOGON` scheduled task.
   - Polls a randomized HTTPS path and executes the response body as Python in a daemon thread (`exec`), giving full remote code execution.
   - Refreshes the blockchain-resolved C2 URL every ~300 seconds and reloads config every 60 seconds.

### Quick indicators (defanged for display; raw values are in `IOCs.md` code blocks)

```text
C2 fallback:      hxxps://october28floor[.]eastus[.]cloudapp[.]azure[.]com
Contract:         0x41179162599919ad4eadcabc2cfefc1133269c2c
Selector:         0x7d434425  (getString(address))
Lookup key:       0xeb7d120ea01D624e4FC8D3CF8e90595d55083D06
Build UUID:       28e87a30-1457-4d94-93bb-d3c9a3bfe030

Stage 1 .cmd SHA-256:    3aaaa49a0c4b139a8098b27dba31235571f68b32d96e25669e7febe6c82976d9
Stage 2 .vbs SHA-256:    61d6b309d9774d13d632322816260e082f96293087333e7a379310e7b0796be0
Stage 3 loader SHA-256:  905e2e48e90e0d4aa332e7c39e9d7a41407fdc5bc78bad14c46294ec5c08b784
Stage 4 payload SHA-256: a0501b667a166efa07bfa4f376d24e97948c68661a13e37ce6a6029edcbee0aa
Derived .bin SHA-256:    d79112cd7e8107719c63f901896f74154d5cf3d8aa20937c4ecb2f56ae28db46
```

The derived `.bin` hash is reconstructed from the plaintext Stage 4 payload using the Stage 3 XOR transform; the actual encrypted `Ac2cwRJF6zPS.bin` was not present in the supplied archives.

---

## What is in `IOCs.md`

- **Section 0:** archive/extracted artifact identification, hashes, and derived artifact hash.
- **Sections 1–5:** execution chain and stage-by-stage IOCs:
  - Stage 1 `.cmd` network/URLs, base64 metadata, host paths, execution commands, masquerade metadata.
  - Stage 2 `.vbs` script content and launcher behavior.
  - Stage 3 loader source and XOR parameters.
  - Stage 4 network/HTTP/blockchain indicators, string-table obfuscation, host artifacts, persistence commands, remote tasking environment, logging strings, notable strings.
- **Section 6:** cross-sample/campaign correlation indicators.
- **Section 7:** MITRE ATT&CK mapping.
- **Section 8:** behavioral detection opportunities.
- **Section 9:** limitations and confidence.
- **Section 10:** starter YARA and Sigma rules inline.
- **Appendix A:** all 161 decoded Stage 4 string-table entries.

---

## Detection notes

- **Process lineage:** `.cmd` relaunch with `POSTCFG` → `curl.exe` / `tar.exe` / `powershell.exe` → `WScript.exe //B //NOLOGO run1w7zzg.vbs ConfigEngine.exe xBoInRMFWK.py` → `ConfigEngine.exe` → `schtasks.exe /Create /TN MicrosoftEdgeUpdateTask<hex> ... /SC ONLOGON /RL LIMITED /F`.
- **File artifacts:** `SharedRuntime\ConfigEngine.exe` beside a `.cmd`/`.vbs`/`.py` triad; `%LOCALAPPDATA%\<4hex>` or fallback `<8hex>` directory with a 6-hex base64-JSON config file; `MicrosoftEdgeUpdate.cmd` in the user Startup folder; optional `%APPDATA%\svchost_py.log`.
- **Network:** `GET /api/<8hex>/<uuid>/<8hex>.<png|jpg|gif|css|ico|webp>?<param>=28e87a30-1457-4d94-93bb-d3c9a3bfe030` with `X-Bot-Type: python` and self-`Referer`; JSON-RPC `eth_call` POSTs to public Ethereum RPC providers with selector `0x7d434425` and calldata for lookup key `0xeb7d...3D06`.
- **False-positive caution:** the nine Ethereum RPC endpoints and `python.org` are legitimate shared infrastructure. Correlate with process context, calldata, and host artifacts rather than blocking them wholesale.

---

## Sanitization & defanging

- Removed local workspace paths, usernames, hostnames, and lab-specific details from the published documents.
- No samples, encrypted payloads, reconstructed `.bin` files, or deobfuscated payload copies are included.
- This `README.md` uses defanged display notation (`hxxps`, `[.]`); `IOCs.md` keeps raw indicators inside code blocks for copy/paste detection and hunting. Do not visit any listed attacker infrastructure.
- YARA and Sigma rules intentionally retain raw indicator strings so they remain usable as detection content.

---

## Context & limitations

- The `0x7d434425` selector matches Keccak-256(`getString(address)`)[:4], and the blockchain dead-drop design overlaps publicly documented **EtherRAT** reporting. Sample-specific contract/lookup key/domain/build UUID are distinct; attribution is not independently established by this static analysis.
- Dynamic behavior, the live contract value, and any operator tasking are **not** covered here. Remote tasking code is fetched at runtime and is not present in the sample.
- The derived `Ac2cwRJF6zPS.bin` hash depends on the assumption that the provided `a0501...py` is the exact plaintext payload.
- Analysis is provided for defensive research and threat hunting. Do not execute untrusted samples outside an isolated lab.
