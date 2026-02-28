# Security Vulnerability Report

**Repository**: VulnerableServiceCode
**Scan Date**: 2026-02-28
**Files Analyzed**: `Encryption.cs`, `TaskRunner.cs`
**Severity Scale**: Critical / High / Medium / Low

---

## Executive Summary

The codebase contains **10 distinct vulnerabilities** across two files. The most critical issues are hardcoded credentials, execution of untrusted code from a world-writable directory, and registry-controlled arbitrary code execution — all of which can lead to privilege escalation or full system compromise in a service context.

---

## Findings

---

### [CRITICAL] VUL-01 — Hardcoded Encryption Key and IV

**File**: `Encryption.cs`, Lines 10–11
**CWE**: CWE-798 (Use of Hard-coded Credentials)

**Description**:
The AES encryption key and initialization vector (IV) are hardcoded directly in source code as public string fields. Any developer, code reviewer, or attacker with access to the source repository can trivially recover the key material, compromising all data encrypted with this implementation.

```csharp
public string encryptionKey = "xH*Su^4*eQwW7VNHyVNJ6$N^AR3S&SfkbkB!LDa98r%Gn";
public string initializationVector = "Qbfa7ct#u#*9YVtfCyp3Z89iA^%G!QMtXS5ixc@vyRFEv";
```

**Remediation**:
- Store encryption keys in a secure secrets manager (e.g., Azure Key Vault, AWS Secrets Manager, Windows DPAPI/CNG).
- Never commit key material to source control.
- Rotate any key that has been exposed in a repository.

---

### [CRITICAL] VUL-02 — Execution of Untrusted Code from World-Writable Directory

**File**: `TaskRunner.cs`, Lines 18, 28 / Lines 35, 50–54
**CWE**: CWE-427 (Uncontrolled Search Path Element), CWE-114 (Process Control)

**Description**:
`RunBackup()` executes `C:\DevTools\Backup.exe` and `RunHelperFunctions()` loads `C:\DevTools\Helper.dll` via `rundll32.exe`. The README explicitly states that `C:\DevTools` is writable by **all users**. Any local user can replace these files with malicious executables/DLLs. If the service runs under an elevated account (e.g., SYSTEM, LocalService), this is a straightforward local privilege escalation.

```csharp
string backupLocation = @"C:\DevTools\Backup.exe";
// ...
Process.Start(backupLocation);

// ...
helperStartInfo.Arguments = @"C:\DevTools\Helper.dll,EntryPoint";
```

**Remediation**:
- Store and execute trusted binaries from a directory that is writable only by administrators (e.g., `C:\Program Files\...`).
- Verify the digital signature of any executable or DLL before loading it using `Authenticode` / `WinVerifyTrust`.
- Apply the principle of least privilege: the service should not require executables to reside in world-writable paths.

---

### [CRITICAL] VUL-03 — Registry-Controlled Arbitrary Code Execution

**File**: `TaskRunner.cs`, Lines 61–73
**CWE**: CWE-114 (Process Control), CWE-15 (External Control of System or Configuration Setting)

**Description**:
`RunRegistryCommand()` reads an executable path from `HKEY_LOCAL_MACHINE\SOFTWARE\VulnerableService\CleanupScriptLocation` and executes whatever it finds there without any validation. If an attacker can write to this registry key (via misconfigured ACLs, which is common under `HKLM\SOFTWARE`), they can point it to any arbitrary executable and have it run in the service's security context.

```csharp
string executablePath = (string)Registry.GetValue(
    @"HKEY_LOCAL_MACHINE\SOFTWARE\VulnerableService",
    "CleanupScriptLocation", null);
// ...
Process.Start(executablePath);
```

**Remediation**:
- Restrict write access to `HKLM\SOFTWARE\VulnerableService` to administrators only (verify ACLs).
- Validate the executable path against an allowlist of trusted locations.
- Verify the digital signature of the executable before running it.
- Avoid user-configurable code execution paths entirely; prefer built-in, statically defined logic.

---

### [HIGH] VUL-04 — Public Exposure of Secret Fields

**File**: `Encryption.cs`, Lines 10–11
**CWE**: CWE-200 (Exposure of Sensitive Information)

**Description**:
Both `encryptionKey` and `initializationVector` are declared `public`. Any other class in the assembly (or via reflection from outside) can read these values at runtime, further widening the attack surface beyond just source code access.

```csharp
public string encryptionKey = ...;
public string initializationVector = ...;
```

**Remediation**:
- Declare sensitive fields `private` or `private readonly`.
- Ideally, never materialize key bytes as a `string`; use `byte[]` or `SecureString` and clear them from memory after use.

---

### [HIGH] VUL-05 — Static (Reused) IV in AES-CBC

**File**: `Encryption.cs`, Lines 11, 19, 39
**CWE**: CWE-329 (Not Using a Random IV with CBC Mode)

**Description**:
The IV is hardcoded and identical for every encryption operation. AES-CBC is not semantically secure when the same key and IV pair are reused. An attacker who observes multiple ciphertexts encrypted under the same key/IV can detect identical plaintext prefixes (a "BEAST"-style information leak) and, in some scenarios, can mount more powerful attacks.

**Remediation**:
- Generate a fresh, cryptographically random IV for every encryption call:
  ```csharp
  encryptor.GenerateIV();
  byte[] iv = encryptor.IV; // prepend to or store alongside the ciphertext
  ```
- The IV does not need to be secret — prepend it to the ciphertext so the decryptor can reconstruct it.

---

### [HIGH] VUL-06 — AES Key Truncation (Key/IV Length Mismatch)

**File**: `Encryption.cs`, Lines 17–19
**CWE**: CWE-310 (Cryptographic Issues)

**Description**:
`KeySize` is set to 128 bits (16 bytes), but the hardcoded key string is 46 characters. `GetBytes()` silently returns all 46 bytes; the `AesCryptoServiceProvider` will either throw at runtime or silently truncate to 16 bytes depending on the version. The same applies to the IV. This leads to inconsistent behavior and weaker-than-intended key material.

**Remediation**:
- Use a proper key derivation function (e.g., `Rfc2898DeriveBytes` / PBKDF2) to derive exactly the required number of key bytes from a passphrase, or use a randomly generated 16/32-byte key stored securely.
- Never derive an AES key by calling `GetBytes()` directly on a passphrase string.

---

### [HIGH] VUL-07 — No Integrity Check on Executables Before Launch

**File**: `TaskRunner.cs`, Lines 28, 54, 73
**CWE**: CWE-494 (Download of Code Without Integrity Check)

**Description**:
All three `Process.Start()` calls execute binaries without verifying their integrity or authenticity. There is no hash comparison, no Authenticode signature check, and no allowlist validation. Combined with VUL-02 and VUL-03, an attacker needs only to drop a malicious file in the right place.

**Remediation**:
- Use `WinVerifyTrust` (P/Invoke) or PowerShell's `Get-AuthenticodeSignature` to verify code-signing certificates before execution.
- Maintain a cryptographic hash allowlist (SHA-256) of known-good executables and validate before each launch.

---

### [MEDIUM] VUL-08 — Binary Ciphertext Decoded as UTF-8 String

**File**: `Encryption.cs`, Line 29
**CWE**: CWE-116 (Improper Encoding or Escaping of Output)

**Description**:
The raw encrypted byte array is decoded as a UTF-8 string. Encrypted bytes are arbitrary binary data and are not valid UTF-8 sequences; this conversion silently corrupts data (replacement characters `U+FFFD` are inserted), making decryption impossible and masking the actual ciphertext.

```csharp
// WRONG — binary bytes decoded as UTF-8 lose data
string encryptedData = Encoding.UTF8.GetString(encryptedDataBytes, 0, encryptedDataBytes.Length);
```

**Remediation**:
- Encode the ciphertext bytes using Base64:
  ```csharp
  string encryptedData = Convert.ToBase64String(encryptedDataBytes);
  ```
- In `Decrypt()`, decode from Base64 before passing to `TransformFinalBlock`:
  ```csharp
  byte[] decryptbytes = Convert.FromBase64String(dataToDecrypt);
  ```

---

### [MEDIUM] VUL-09 — `Encrypt()` Always Returns Empty String

**File**: `Encryption.cs`, Line 30
**CWE**: CWE-393 (Return of Wrong Status Code / Logic Error)

**Description**:
The `Encrypt()` method computes the ciphertext correctly but then discards it and unconditionally returns `string.Empty`. Any caller of this method receives no output, and callers may silently store or transmit an empty string in place of the actual ciphertext — providing zero confidentiality.

```csharp
string encryptedData = Encoding.UTF8.GetString(encryptedDataBytes, 0, encryptedDataBytes.Length);
return string.Empty; // BUG: should return encryptedData
```

**Remediation**:
- Return the correct variable: `return encryptedData;` (and fix VUL-08 to use Base64).

---

### [MEDIUM] VUL-10 — Syntax and Compile Errors (`Decrypt`, `DecryptLocalSecret`)

**File**: `Encryption.cs`, Lines 45, 56
**CWE**: CWE-398 (Indicator of Poor Code Quality)

**Description**:
Two methods contain errors that prevent the code from compiling:

1. **Line 45** — `decyptbytes` is a typo of `decryptbytes` (missing `r`), causing a `CS0103` undefined name compile error in `Decrypt()`.
2. **Line 56** — `DecryptLocalSecret()` contains multiple errors:
   - `ProtectedData.UnProtect` should be `ProtectedData.Unprotect` (wrong capitalization).
   - `ConvertFrom.Base64String` is PowerShell syntax; the C# equivalent is `Convert.FromBase64String`.
   - There is a mismatched parenthesis (unclosed `(`).

```csharp
// Line 45 — undefined variable 'decyptbytes'
byte[] decryptedData = decrypt.TransformFinalBlock(decryptbytes, 0, decyptbytes.Length);

// Line 56 — multiple syntax errors
return Encoding.UTF8.GetString(ProtectedData.UnProtect(
    (ConvertFrom.Base64String(encryptedData), (byte[])null, DataProtectionScope.LocalMachine));
```

**Remediation**:
- Fix the typo on line 45: change `decyptbytes.Length` to `decryptbytes.Length`.
- Fix line 56: use `ProtectedData.Unprotect` and `Convert.FromBase64String`, and balance the parentheses:
  ```csharp
  return Encoding.UTF8.GetString(
      ProtectedData.Unprotect(
          Convert.FromBase64String(encryptedData),
          (byte[])null,
          DataProtectionScope.LocalMachine));
  ```

---

## Vulnerability Summary Table

| ID     | Severity | File             | Line(s)   | Title                                          |
|--------|----------|------------------|-----------|------------------------------------------------|
| VUL-01 | Critical | Encryption.cs    | 10–11     | Hardcoded encryption key and IV                |
| VUL-02 | Critical | TaskRunner.cs    | 18, 28, 35, 50–54 | Execution from world-writable directory |
| VUL-03 | Critical | TaskRunner.cs    | 61–73     | Registry-controlled arbitrary code execution   |
| VUL-04 | High     | Encryption.cs    | 10–11     | Public exposure of secret fields               |
| VUL-05 | High     | Encryption.cs    | 11, 19, 39 | Static (reused) IV in AES-CBC                 |
| VUL-06 | High     | Encryption.cs    | 17–19     | AES key truncation / length mismatch           |
| VUL-07 | High     | TaskRunner.cs    | 28, 54, 73 | No integrity check before code execution      |
| VUL-08 | Medium   | Encryption.cs    | 29        | Binary ciphertext decoded as UTF-8             |
| VUL-09 | Medium   | Encryption.cs    | 30        | `Encrypt()` always returns empty string        |
| VUL-10 | Medium   | Encryption.cs    | 45, 56    | Syntax and compile errors                      |

---

## General Recommendations

1. **Secrets management**: Use a dedicated secrets store (Azure Key Vault, DPAPI, environment variables injected at deploy time) — never embed credentials in source code.
2. **Least privilege**: Run the service under a minimal-privilege account so that even if code execution is achieved, the blast radius is limited.
3. **Allowlist executable paths**: Restrict which binaries the service is permitted to launch, and enforce this via code, not just directory permissions.
4. **Code review and static analysis**: Integrate a SAST tool (e.g., Roslyn analyzers, SonarQube, Semgrep) into the CI pipeline to catch hardcoded secrets, unsafe API usage, and compile errors before merge.
5. **Replace deprecated APIs**: Replace `AesCryptoServiceProvider` with `Aes.Create()` which returns a platform-appropriate implementation.
