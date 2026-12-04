# Madsteg

| Field | Details |
|---|---|
| **Category** | `Stego` |
| **Difficulty** | `Medium` |
| **Points** | `250 pts` |
| **Author** | `MUA254`|
| **Flag** | `sensei{4tb4sh_ciph3r_3mb3d_st3g_g0t_m3_m@d}` |

## Synopsis

The supplied file has a ZIP-looking signature but is not a valid ZIP archive. Repairing its overwritten JPEG/JFIF signature reveals an image. The image contains a password-protected text file; that file combines a Base64 clue, an Atbash clue, and a StegZero Unicode payload. The hidden Vigenère ciphertext decrypts with the key recovered from the visible clues to the flag personalized for the team's ID.

## Skills Required

- Basic file-signature and hexadecimal inspection.
- Familiarity with Linux command-line tools and wordlists.
- Basic Base64, Atbash, zero-width Unicode, and Vigenère concepts.

## Skills Learned

- File extensions and leading magic bytes can be misleading.
- Steghide can embed an additional file inside a JPEG, and StegSeek can test a wordlist against its passphrase.
- Invisible Unicode characters can carry a framed hidden message.
- Multiple clues can combine to form a Vigenère key, and team-specific identifiers can be included in the plaintext flag.

## Tools Used

| Tool | Purpose |
|---|---|
| `file and a hex editor` | Identify and repair the overwritten JPEG/JFIF signature |
| `stegseek` | Find the Steghide passphrase using a wordlist and extract `secret0.txt` |
| `Base64 decoder` | Decode the first visible clue |
| `StegZero` | Reveal the hidden zero-width Unicode message |
| `Python or CyberChef` | Apply Atbash and decrypt Vigenère |

## Enumeration

### Initial Reconnaissance

The challenge file is named `challengefile.zip`. `file` reports ZIP-like data, but attempts to list or extract a ZIP archive fail because the file has no ZIP directory. Inspecting its first bytes shows:

```text
50 4B 03 04 00 10 4A 46 49 46 ...
```

The bytes after the four-byte prefix begin with `00 10 4A 46 49 46`, the JFIF marker and header fields. The first four bytes are the damaged portion of the JPEG/JFIF signature.

### Repair the Image Signature

Open a copy in a hex editor and replace only the first four bytes:

```text
50 4B 03 04  ->  FF D8 FF E0
```

Save the repaired copy as `sensei.jpg`. Confirm it is an image:

```bash
file sensei.jpg
```

The result is a 460×460 JPEG/JFIF logo. The original challenge artifact should be left unchanged.

## Hidden-File Analysis

Run StegSeek against the repaired image with the RockYou wordlist:

```bash
stegseek sensei.jpg /usr/share/wordlists/rockyou.txt
```

On systems where RockYou is compressed, create an uncompressed copy first:

```bash
sudo gzip -dk /usr/share/wordlists/rockyou.txt.gz
```

StegSeek recovers the passphrase `letmein` and extracts the embedded file `secret0.txt`. The file contains ordinary text mixed with invisible Unicode characters; a terminal display may not make those characters apparent.

## Clue Analysis and Exploitation

### Base64 clue

Remove or ignore the zero-width carrier characters to read the first visible line, then Base64-decode it:

```text
SSBhbSB0aGUgd2F5LCB0cnV0aCBhbmQgbGlmZSBzYWl0aCBKZXN1cyBidXQgaSB2ZXJpbHkgc2F5IHVudG8geW91IGltIHRoZSBtYXN0ZXIga2V5
```

The result is a sentence ending with the clue “im the master key.” It indicates that another visible clue supplies the key.

### Atbash clue

The second visible line ends with:

```text
nzhgvigsvszxp
```

Applying Atbash gives:

```text
masterthehack
```

This is the Vigenère key. The Base64 sentence points the solver toward the Atbash clue.

### Zero-width payload

Paste the full extracted text—not a manually retyped or Unicode-cleaned copy—into StegZero's **Reveal** input. The zero-width characters reveal a Vigenère ciphertext.

### Decrypt the Vigenère text

Use `masterthehack` as the key. The challenge uses the standard letter-only Vigenère convention: letters are shifted, while braces, digits, underscores, and `@` are preserved and do not advance the key. Decrypting the ciphertext for the assigned artifact yields:

```text
sensei{4tb4sh_ciph3r_3mb3d_st3g_g0t_m3_m@d}
```

## Dead Ends and Lessons

- Treating `challengefile.zip` as a real ZIP archive fails because only the prefix was changed; there is no ZIP central directory.
- The Base64 output is a clue, not the flag.
- The output of StegZero is ciphertext, not plaintext; the Atbash clue is needed to recover the Vigenère key.
- Steganography hides data but is not a substitute for encryption. A weak Steghide passphrase can be recovered with a common wordlist.

## References

- [StegSeek project](https://github.com/RickdeJager/StegSeek) — wordlist-based Steghide passphrase recovery.
- [StegZero](https://stegzero.com/) — local-browser zero-width Unicode encoder and decoder.
- [StegZero source and protocol documentation](https://github.com/Clevis22/StegZero) — Standard-mode Unicode frame details.

---

> “A file's name is only the first clue.”
>
> — `@mua254` | CYBERSENSEI-EH
