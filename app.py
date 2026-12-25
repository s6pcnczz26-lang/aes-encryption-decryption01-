
import base64
import streamlit as st
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes

# AES-GCM configuration
NONCE_SIZE = 12
TAG_SIZE = 16
SALT_SIZE = 16
ITERATIONS = 200_000


def derive_key(passphrase, salt):
    return PBKDF2(
        passphrase.encode("utf-8"),
        salt,
        dkLen=32,
        count=ITERATIONS,
        hmac_hash_module=SHA256
    )


def get_encryption_key(mode, key_text, salt=None):
    if mode == "Passphrase":
        if len(key_text) < 8:
            raise ValueError("Passphrase must have at least 8 characters.")
        if salt is None:
            salt = get_random_bytes(SALT_SIZE)
        return derive_key(key_text, salt), salt

    try:
        key = bytes.fromhex(key_text.strip())
    except ValueError:
        raise ValueError("Enter a valid hexadecimal key.")

    if len(key) not in (16, 24, 32):
        raise ValueError("Hex key must be 16, 24, or 32 bytes.")

    return key, None


def encrypt_message(message, mode, key_text):
    salt = get_random_bytes(SALT_SIZE) if mode == "Passphrase" else None

    key, salt = get_encryption_key(mode, key_text, salt)

    nonce = get_random_bytes(NONCE_SIZE)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)

    ciphertext, tag = cipher.encrypt_and_digest(
        message.encode("utf-8")
    )

    if mode == "Passphrase":
        packed = b"P" + salt + nonce + tag + ciphertext
    else:
        packed = b"H" + nonce + tag + ciphertext

    return base64.b64encode(packed).decode("utf-8")


def decrypt_message(encoded, mode, key_text):
    try:
        packed = base64.b64decode(encoded.strip(), validate=True)
    except Exception:
        raise ValueError("Invalid Base64 ciphertext.")

    if not packed:
        raise ValueError("Ciphertext is empty.")

    marker = packed[:1]

    if marker == b"P":
        if mode != "Passphrase":
            raise ValueError("Select Passphrase mode to decrypt this message.")

        if len(packed) < 1 + SALT_SIZE + NONCE_SIZE + TAG_SIZE:
            raise ValueError("Ciphertext is incomplete.")

        salt = packed[1:1 + SALT_SIZE]
        start = 1 + SALT_SIZE
        nonce = packed[start:start + NONCE_SIZE]
        tag = packed[start + NONCE_SIZE:start + NONCE_SIZE + TAG_SIZE]
        ciphertext = packed[start + NONCE_SIZE + TAG_SIZE:]

        key, _ = get_encryption_key(mode, key_text, salt)

    elif marker == b"H":
        if mode != "Hexadecimal Key":
            raise ValueError("Select Hexadecimal Key mode to decrypt this message.")

        if len(packed) < 1 + NONCE_SIZE + TAG_SIZE:
            raise ValueError("Ciphertext is incomplete.")

        nonce = packed[1:1 + NONCE_SIZE]
        tag = packed[1 + NONCE_SIZE:1 + NONCE_SIZE + TAG_SIZE]
        ciphertext = packed[1 + NONCE_SIZE + TAG_SIZE:]

        key, _ = get_encryption_key(mode, key_text)

    else:
        raise ValueError("Unrecognized ciphertext format.")

    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    plaintext = cipher.decrypt_and_verify(ciphertext, tag)

    return plaintext.decode("utf-8")


# ---------------- USER INTERFACE ----------------

st.set_page_config(
    page_title="AES Encryption & Decryption",
    page_icon="🔐",
    layout="centered"
)

st.title("🔐 AES Encryption & Decryption")
st.write("Secure message encryption and decryption using AES-GCM.")

st.info(
    "AES-GCM provides confidentiality and authentication. "
    "Use the same key mode and key when decrypting."
)

st.subheader("1. Select Key Method")

mode = st.radio(
    "Choose your key method:",
    ["Passphrase", "Hexadecimal Key"]
)

if "generated_key" not in st.session_state:
    st.session_state.generated_key = ""

if mode == "Passphrase":
    key_text = st.text_input(
        "Enter your passphrase",
        type="password",
        help="Minimum 8 characters."
    )
else:
    key_text = st.text_input(
        "Enter hexadecimal key",
        value=st.session_state.generated_key,
        help="Use 32, 48, or 64 hexadecimal characters."
    )

    if st.button("Generate Random 256-bit Key"):
        st.session_state.generated_key = get_random_bytes(32).hex()
        st.rerun()

    if st.session_state.generated_key:
        st.code(st.session_state.generated_key)
        st.caption("Save this key securely. You need it to decrypt.")

st.divider()

st.subheader("2. Encrypt a Message")

message = st.text_area(
    "Enter the plaintext message:",
    height=120,
    placeholder="Type your message here..."
)

if st.button("🔒 Encrypt Message", use_container_width=True):
    if not message:
        st.error("Please enter a message.")
    elif not key_text:
        st.error("Please enter a key or passphrase.")
    else:
        try:
            result = encrypt_message(message, mode, key_text)
            st.session_state.ciphertext = result
            st.success("Message encrypted successfully!")
        except Exception as error:
            st.error(str(error))

if "ciphertext" in st.session_state:
    st.text_area(
        "Encrypted ciphertext (Base64):",
        value=st.session_state.ciphertext,
        height=120
    )

    st.download_button(
        "Download Ciphertext",
        data=st.session_state.ciphertext,
        file_name="encrypted_message.txt",
        mime="text/plain"
    )

st.divider()

st.subheader("3. Decrypt a Message")

cipher_input = st.text_area(
    "Paste ciphertext to decrypt:",
    height=120,
    placeholder="Paste your Base64 ciphertext here..."
)

if st.button("🔓 Decrypt Message", use_container_width=True):
    if not cipher_input.strip():
        st.error("Please enter ciphertext.")
    elif not key_text:
        st.error("Please enter the original key or passphrase.")
    else:
        try:
            result = decrypt_message(cipher_input, mode, key_text)
            st.success("Message decrypted and authenticated successfully!")
            st.text_area("Decrypted plaintext:", value=result, height=120)
        except Exception:
            st.error(
                "Decryption failed. Check your key, key method, "
                "and ciphertext. The message may have been modified."
            )

st.divider()

st.caption("Developed as an AES-GCM encryption and decryption project.")
