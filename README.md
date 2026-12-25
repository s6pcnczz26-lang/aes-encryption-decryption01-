🔐 AES Encryption & Decryption

Project Overview

This project is a Python-based web application that demonstrates secure message encryption and decryption using the Advanced Encryption Standard (AES) in Galois/Counter Mode (GCM).

The application provides a simple interface that allows users to encrypt plaintext messages and decrypt ciphertext using a secure key.

🚀 Live Application

Open AES Encryption & Decryption

Features

* AES-GCM message encryption and decryption.
* Passphrase-based key derivation using PBKDF2-HMAC-SHA256.
* Support for hexadecimal keys (128, 192 and 256 bits).
* Random 256-bit key generation.
* Base64-encoded ciphertext output.
* Authentication and tamper detection.
* Interactive web interface built with Streamlit.

Technologies Used

* Python
* Streamlit
* PyCryptodome
* AES-GCM
* PBKDF2
* SHA-256

How to Use

1. Open the live application.
2. Select either Passphrase or Hexadecimal Key.
3. Enter your passphrase or encryption key.
4. Enter a plaintext message.
5. Click Encrypt Message.
6. Copy the generated ciphertext.
7. Paste it into the decryption section.
8. Use the same key method and key to decrypt the message.
9. Verify that the original plaintext is recovered.

Installation and Local Setup

Clone the repository:

git clone https://github.com/s6pcncz26-lang/aes-encryption-decryption01-.git

Install dependencies:

pip install -r requirements.txt

Run the application:

streamlit run app.py

Security

AES-GCM provides confidentiality and authentication. Decryption fails if the ciphertext or authentication data has been modified or the wrong key is supplied.

Note: This application is intended for educational and demonstration purposes. Do not enter confidential information into the public demonstration application.

Author

IBRAAH WAVE
