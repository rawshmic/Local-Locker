import streamlit as st
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import base64
import os

def get_key(pw, salt):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=600000
    )
    return base64.urlsafe_b64encode(kdf.derive(pw.encode()))

def lock_file(pw, data, original_name):
    salt = os.urandom(16)
    key = get_key(pw, salt)
    f = Fernet(key)
    encrypted = f.encrypt(data)
    return salt + encrypted, original_name + ".locked"

def unlock_file(pw, encrypted_data):
    salt = encrypted_data[:16]
    key = get_key(pw, salt)
    f = Fernet(key)
    return f.decrypt(encrypted_data[16:])

st.title("🔒 File Locker (PBKDF2 + Fernet) — Desktop Saving Edition")
tab1, tab2 = st.tabs(["🔐 Lock Files", "🔓 Unlock Files"])

# -------------------------------- LOCK TAB --------------------------------
with tab1:
    st.header("Drag file → Password → Saves .locked to Desktop")
    pw1 = st.text_input("Password", type="password", key="a")
    files = st.file_uploader("Drop files here", accept_multiple_files=True, key="b")

    if st.button("CREATE .LOCKED FILES", type="primary") and pw1 and files:
        desktop = os.path.join(os.path.expanduser("~"), "Desktop")

        for f in files:
            encrypted_data, new_name = lock_file(pw1, f.getvalue(), f.name)
            locked_path = os.path.join(desktop, new_name)

            with open(locked_path, "wb") as locked_file:
                locked_file.write(encrypted_data)

            st.success(f"✅ Saved {new_name} to Desktop!")

        st.balloons()

# -------------------------------- UNLOCK TAB --------------------------------
with tab2:
    st.header("Drag .locked file → Enter Password → Download original")
    pw2 = st.text_input("Same password", type="password", key="c")
    locked = st.file_uploader("Drop locked files here", accept_multiple_files=True, key="d")

    if st.button("UNLOCK", type="primary") and pw2 and locked:
        for lf in locked:
            try:
                plain = unlock_file(pw2, lf.getvalue())
                name = lf.name.replace(".locked", "")
                st.download_button(f"Download {name}", plain, file_name=name)
                st.success(f"✅ Unlocked {lf.name}")
            except InvalidToken:
                st.error(f"❌ Wrong password or corrupted file → {lf.name}")
