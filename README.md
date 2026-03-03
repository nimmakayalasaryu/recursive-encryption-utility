\# Recursive File and Folder Encryption Utility



\## Overview



This project implements a secure recursive encryption and decryption utility using modern cryptographic primitives.  

It supports AES (multiple modes) and ChaCha20, along with HMAC-SHA256 for message authentication.



The tool can process both individual files and entire directory structures recursively.



---



\## Features



\- AES (CBC, CTR, OFB, CFB modes)

\- ChaCha20 stream cipher

\- HMAC-SHA256 authentication (Encrypt-then-MAC)

\- Password-based key derivation

\- Recursive folder encryption

\- Metadata-based secure packaging

\- Authentication verification before decryption



---



\## Supported Configurations



\### AES

\- Key sizes: 128 / 192 / 256 bits

\- Modes:

&nbsp; - CBC

&nbsp; - CTR

&nbsp; - OFB

&nbsp; - CFB



\### ChaCha20

\- 256-bit key

\- 128-bit nonce



---



\## Security Design



\- Random IV generation for AES

\- Secure nonce handling for ChaCha20

\- PKCS7 padding for CBC mode

\- Encrypt-then-MAC construction

\- HMAC verification using `compare\_digest()` to prevent timing attacks

\- Self-describing encrypted file format



---



\## How to Run



Install dependencies:



Run the program:



Follow the interactive CLI prompts.



---



\## Example Workflow



1\. Choose Encrypt (E)

2\. Provide file or folder path

3\. Select cipher (AES or ChaCha20)

4\. Select mode (if AES)

5\. Select key size

6\. Enter password

7\. Encrypted file saved with `.enc` extension



For decryption:

\- Select Decrypt (D)

\- Provide correct key size and password

\- Authentication is verified before decryption



---





